document.getElementById('message').textContent = decodeURIComponent(location.hash.slice(1));
chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  chrome.action.setBadgeText({ tabId: tab.id, text: '' });
  chrome.action.setPopup({ tabId: tab.id, popup: '' });
});
