/**
 * Chatbot JavaScript
 */

document.addEventListener("DOMContentLoaded", function () {
  setupChatForm();
  setupQuickQuestions();
  setupChatInput();
});

function setupChatInput() {
  const input = document.getElementById("chatInput");
  const chatForm = document.getElementById("chatForm");

  if (!input || !chatForm) return;

  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      chatForm.requestSubmit();
    }
  });

  input.addEventListener("input", () => {
    input.style.height = "auto";
    input.style.height = `${Math.min(input.scrollHeight, 140)}px`;
  });
}

/**
 * Setup chat form
 */
function setupChatForm() {
  const chatForm = document.getElementById("chatForm");

  if (chatForm) {
    chatForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("chatInput");
      if (!input) return;
      const message = input.value.trim();
      await sendChatMessage(message, true);
    });
  }
}

async function sendChatMessage(message, clearInput = false) {
  const input = document.getElementById("chatInput");
  const btnSend = document.getElementById("btnSendChat");
  const normalizedMessage = String(message || "").trim();

  if (!normalizedMessage) return;

  if (clearInput && input) {
    input.value = "";
    input.style.height = "48px";
  }

  if (btnSend) btnSend.disabled = true;

  addChatMessage(normalizedMessage, "user");
  showTypingIndicator();

  try {
    const response = await apiCall("/api/chat", "POST", {
      message: normalizedMessage,
    });

    hideTypingIndicator();

    if (response.success) {
      addChatMessage(response.response, "bot");
    } else {
      addChatMessage(response.error || "Sorry, something went wrong.", "bot");
    }
  } catch (error) {
    hideTypingIndicator();
    addChatMessage("Failed to get response. Please try again.", "bot");
  } finally {
    if (btnSend) btnSend.disabled = false;
    if (input) input.focus();
    scrollChatToBottom();
  }
}

/**
 * Setup quick questions
 */
function setupQuickQuestions() {
  const quickButtons = document.querySelectorAll(".quick-question");

  quickButtons.forEach((btn) => {
    btn.addEventListener("click", async () => {
      const question = btn.textContent.trim();
      await sendChatMessage(question, false);
    });
  });
}

/**
 * Add chat message
 */
function addChatMessage(message, sender) {
  const container = document.getElementById("chatContainer");
  if (!container) return;

  const avatar = sender === "bot" ? "bi-robot" : "bi-person";

  const formattedMessage = formatChatMessage(message);

  const messageHTML = `
        <div class="chat-message ${sender}">
            <div class="message-avatar">
                <i class="bi ${avatar}"></i>
            </div>
            <div class="message-content">
          <div class="message-text">${formattedMessage}</div>
            </div>
        </div>
    `;

  container.insertAdjacentHTML("beforeend", messageHTML);
  scrollChatToBottom();
}

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text;
  return div.innerHTML;
}

function formatChatMessage(message) {
  const safe = escapeHtml(String(message || ""));

  return safe
    .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
    .replace(/\*(.*?)\*/g, "<em>$1</em>")
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\n/g, "<br>");
}

/**
 * Show typing indicator
 */
function showTypingIndicator() {
  const container = document.getElementById("chatContainer");
  if (!container) return;

  const indicatorHTML = `
        <div class="chat-message bot typing-indicator" id="typingIndicator">
            <div class="message-avatar">
                <i class="bi bi-robot"></i>
            </div>
            <div class="message-content">
                <div class="typing-dots">
                    <span></span><span></span><span></span>
                </div>
            </div>
        </div>
    `;

  container.insertAdjacentHTML("beforeend", indicatorHTML);
  scrollChatToBottom();
}

/**
 * Hide typing indicator
 */
function hideTypingIndicator() {
  const indicator = document.getElementById("typingIndicator");
  if (indicator) {
    indicator.remove();
  }
}

/**
 * Scroll chat to bottom
 */
function scrollChatToBottom() {
  const container = document.getElementById("chatContainer");
  if (container) {
    container.scrollTop = container.scrollHeight;
  }
}
