//! The command line, the daemon, and the client that the envault app uses.

mod axi;
mod broker;
mod child;
pub mod cli;
pub mod client;
mod daemon;
mod dialog;
mod dotenv;
pub mod error;
pub mod files;
mod hooks;
pub mod install;
pub mod ipc;
mod layout;
mod manifest;
pub mod mapping;
mod mask;
pub mod polkit;
pub mod popup;
mod seal;
pub mod setup;
mod sync_git;
pub mod vault;
