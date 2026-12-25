use std::{
    ffi::OsString,
    fs::File,
    io::{self, IsTerminal, Read, Write},
    os::{
        fd::AsFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, ExitStatus, Stdio},
    thread::{self, JoinHandle},
};

use nix::{
    libc,
    sys::{
        signal::{SigSet, SigmaskHow, Signal, kill},
        signalfd::{SfdFlags, SignalFd},
        stat::{Mode, umask},
    },
    unistd::Pid,
};
use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    ipc::Secret,
    mask::{Mask, maskable},
};

const FORWARDED: [Signal; 6] = [
    Signal::SIGHUP,
    Signal::SIGINT,
    Signal::SIGQUIT,
    Signal::SIGTERM,
    Signal::SIGUSR1,
    Signal::SIGUSR2,
];

#[derive(Clone, Copy, PartialEq)]
pub enum Masking {
    Always,
    ExceptTerminal,
}

/// Runs the command with the values in its environment and returns its exit code.
pub fn run(
    command: &[OsString],
    values: &[(String, Secret)],
    user_umask: Mode,
    masking: Masking,
) -> Result<u8> {
    let [program, arguments @ ..] = command else {
        return Err(Error::general("no command"));
    };
    let masked = maskable(values.iter().map(|(_, value)| value));
    let mut child = Command::new(program);
    child
        .args(arguments)
        .envs(values.iter().map(|(name, value)| (name, value.as_str())));
    let mask =
        |is_terminal: bool| !masked.is_empty() && (masking == Masking::Always || !is_terminal);
    let mask_output = mask(io::stdout().is_terminal());
    let mask_errors = mask(io::stderr().is_terminal());
    if mask_output {
        child.stdout(Stdio::piped());
    }
    if mask_errors {
        child.stderr(Stdio::piped());
    }

    let mut watched = SigSet::from_iter(FORWARDED);
    watched.add(Signal::SIGCHLD);
    let before = watched.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
    let signals = SignalFd::with_flags(&watched, SfdFlags::SFD_CLOEXEC)?;
    // SAFETY: both calls are async-signal-safe and touch only the new process.
    unsafe {
        child.pre_exec(move || {
            umask(user_umask);
            Ok(before.thread_set_mask()?)
        });
    }
    let mut child = child
        .spawn()
        .map_err(|error| Error::not_started(program, &error))?;
    let mut copies = Vec::new();
    if let Some(output) = child.stdout.take() {
        let to = File::from(io::stdout().as_fd().try_clone_to_owned()?);
        copies.push(copy(output, to, Mask::new(masked.clone()))?);
    }
    if let Some(errors) = child.stderr.take() {
        let to = File::from(io::stderr().as_fd().try_clone_to_owned()?);
        copies.push(copy(errors, to, Mask::new(masked))?);
    }
    let status = wait(&mut child, &signals)?;
    // A process that the command left behind may keep the output open: let signals end the wait.
    before.thread_set_mask()?;
    for copy in copies {
        let _ = copy.join();
    }
    let code = status.code().or(status.signal().map(|signal| 128 + signal));
    Ok(code.and_then(|code| u8::try_from(code).ok()).unwrap_or(1))
}

fn wait(child: &mut Child, signals: &SignalFd) -> Result<ExitStatus> {
    let pid = Pid::from_raw(child.id() as i32);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let Some(received) = signals.read_signal()? else {
            continue;
        };
        let signal = Signal::try_from(received.ssi_signo as i32)?;
        // The terminal sends Ctrl-C to the command as well.
        let from_terminal = received.ssi_code == libc::SI_KERNEL;
        if signal != Signal::SIGCHLD && !from_terminal {
            let _ = kill(pid, signal);
        }
    }
}

fn copy(
    mut from: impl Read + Send + 'static,
    mut to: File,
    mut mask: Mask,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().spawn(move || {
        let mut buffer = Zeroizing::new(vec![0; 64 * 1024]);
        loop {
            let (output, finished) = match from.read(&mut buffer) {
                Ok(0) => (mask.finish(), true),
                Ok(length) => (mask.push(&buffer[..length]), false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            };
            if to.write_all(&output).is_err() || finished {
                return;
            }
        }
    })
}
