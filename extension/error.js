for (const [id, text] of new URLSearchParams(location.hash.slice(1))) {
  document.getElementById(id).textContent = text;
}
chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  chrome.action.setBadgeText({ tabId: tab.id, text: '' });
  chrome.action.setPopup({ tabId: tab.id, popup: '' });
});
