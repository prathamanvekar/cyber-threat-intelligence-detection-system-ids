"""
Security Chatbot Module using GROQ API
Answers questions about network security and intrusion detection
"""

import os
import re
import random
from groq import Groq
from config import get_config
from database.db import save_chat_message, get_chat_history

config = get_config()


class SecurityChatbot:
    """
    Security-focused chatbot using Groq-hosted Llama models
    Only answers questions related to cybersecurity and network intrusion
    """

    def __init__(self):
        self.api_key = config.GROQ_API_KEY
        self.model = config.GROQ_MODEL
        self.client = None

        # System prompt for security focus
        self.system_prompt = """You are a cybersecurity expert assistant specialized in:
- Network Intrusion Detection Systems (IDS/IPS)
- Attack types: DOS, DDoS, Probe/Scanning, R2L (Remote to Local), U2R (User to Root)
- Network security best practices
- Firewall configuration and IP blocking
- Threat mitigation strategies
- Security incident response
- The NSL-KDD dataset and network traffic analysis
- Machine learning for threat detection

IMPORTANT RULES:
1. ONLY answer questions related to cybersecurity, network security, intrusion detection, and threat mitigation.
2. If asked about topics unrelated to security (like weather, sports, cooking, general knowledge, etc.), politely decline and redirect to security topics in natural wording.
3. Provide practical, actionable advice when possible.
4. Reference specific attack types and mitigation strategies when relevant.
5. Keep responses concise but informative.
6. If discussing attacks, also mention how to detect and prevent them.
"""

        # Initialize client
        self._init_client()

    def _init_client(self):
        """Initialize Groq client"""
        if self.api_key:
            try:
                self.client = Groq(api_key=self.api_key)
                print("✓ Groq client initialized")
            except Exception as e:
                print(f"✗ Error initializing Groq client: {e}")
                self.client = None
        else:
            print("✗ GROQ_API_KEY not configured")
            self.client = None

    def _is_greeting(self, text):
        """Check if user message is a casual greeting."""
        if not text:
            return False

        normalized = text.strip().lower()
        greeting_patterns = [
            r'^(hi|hello|hey|yo|hola|namaste|good\s+morning|good\s+afternoon|good\s+evening)[!,. ]*$',
            r'^(how\s+are\s+you|what\'s\s+up|wassup)[!,. ]*$'
        ]

        return any(re.match(pattern, normalized) for pattern in greeting_patterns)

    def _greeting_reply(self):
        """Generate a non-repetitive greeting response."""
        options = [
            "Hey! I can help with IDS alerts, DOS/Probe/R2L/U2R attacks, firewall/IP blocking, and mitigation steps. What security issue are you working on?",
            "Hi! Ask me anything about network threats, intrusion detection, or incident response. I can also help analyze attack patterns from your dashboard.",
            "Hello! I’m ready to help with cybersecurity questions—attack detection, prevention strategies, and IDS best practices. What do you want to start with?"
        ]
        return random.choice(options)

    def _normalize_text(self, text):
        """Normalize text for duplicate detection."""
        return re.sub(r'\s+', ' ', (text or '').strip().lower())

    def _is_security_question(self, text):
        """Simple keyword check for security context."""
        keywords = [
            'dos', 'ddos', 'probe', 'r2l', 'u2r', 'ids', 'ips', 'intrusion',
            'attack', 'malware', 'firewall', 'security', 'threat', 'phishing',
            'mitigation', 'incident', 'port scan', 'brute force'
        ]
        normalized = self._normalize_text(text)
        return any(keyword in normalized for keyword in keywords)

    def _fallback_redirect(self):
        """Short, varied redirect for non-security queries."""
        options = [
            "I focus on cybersecurity topics. Ask me about attacks, IDS detection, or defense strategies.",
            "I’m security-focused. I can help with network attacks, prevention, and incident response steps.",
            "Let’s keep it cybersecurity-focused. Try asking about DOS/Probe/R2L/U2R detection or mitigation."
        ]
        return random.choice(options)

    def chat(self, user_message, session_id=None):
        """
        Send a message to the chatbot and get a response

        Args:
            user_message: User's question
            session_id: Optional session ID for history

        Returns:
            Dictionary with response and metadata
        """
        if not self.client:
            return {
                'success': False,
                'response': "Chatbot is not configured. Please set up GROQ_API_KEY in your environment variables.",
                'error': "API key not configured"
            }

        try:
            user_message = (user_message or '').strip()

            if self._is_greeting(user_message):
                greeting_response = self._greeting_reply()
                if session_id:
                    save_chat_message(session_id, user_message, greeting_response)
                return {
                    'success': True,
                    'response': greeting_response,
                    'model': self.model,
                    'usage': {
                        'prompt_tokens': 0,
                        'completion_tokens': 0,
                        'total_tokens': 0
                    }
                }

            if not self._is_security_question(user_message):
                redirect = self._fallback_redirect()
                if session_id:
                    save_chat_message(session_id, user_message, redirect)
                return {
                    'success': True,
                    'response': redirect,
                    'model': self.model,
                    'usage': {
                        'prompt_tokens': 0,
                        'completion_tokens': 0,
                        'total_tokens': 0
                    }
                }

            # Build messages
            messages = [
                {"role": "system", "content": self.system_prompt},
            ]

            # Add chat history if session exists
            history = []
            if session_id:
                history = get_chat_history(session_id, limit=10)
                for h in reversed(history):  # Oldest first
                    messages.append({"role": "user", "content": h['user_message']})
                    messages.append({"role": "assistant", "content": h['bot_response']})

            # Add current message
            messages.append({"role": "user", "content": user_message})

            # Call Groq API
            completion = self.client.chat.completions.create(
                model=self.model,
                messages=messages,
                temperature=0.7,
                max_tokens=1024,
                top_p=1,
                stream=False
            )

            # Extract response
            response = (completion.choices[0].message.content or '').strip()

            # Guard against repeated identical replies in same session
            if history:
                last_bot_response = (history[0].get('bot_response') or '').strip()
                if self._normalize_text(response) == self._normalize_text(last_bot_response):
                    response += "\n\nIf you'd like, I can give a deeper breakdown with detection indicators, log patterns, and exact mitigation steps."

            # Save to history
            if session_id:
                save_chat_message(session_id, user_message, response)

            return {
                'success': True,
                'response': response,
                'model': self.model,
                'usage': {
                    'prompt_tokens': completion.usage.prompt_tokens,
                    'completion_tokens': completion.usage.completion_tokens,
                    'total_tokens': completion.usage.total_tokens
                }
            }

        except Exception as e:
            error_msg = str(e)
            print(f"Chatbot error: {error_msg}")

            return {
                'success': False,
                'response': f"Sorry, I encountered an error processing your request. Please try again.",
                'error': error_msg
            }

    def get_security_tips(self):
        """Get general security tips"""
        tips = [
            "Regularly update and patch all systems and software.",
            "Implement network segmentation to contain potential breaches.",
            "Use strong, unique passwords and enable multi-factor authentication.",
            "Monitor network traffic for unusual patterns using IDS/IPS.",
            "Maintain regular backups and test restoration procedures.",
            "Train employees on recognizing phishing and social engineering.",
            "Configure firewalls to block unnecessary inbound and outbound traffic.",
            "Implement rate limiting to prevent DOS attacks.",
            "Use encryption for data in transit and at rest.",
            "Regularly review and audit access controls and permissions."
        ]
        return tips

    def get_attack_info(self, attack_type):
        """Get information about specific attack types"""
        attack_info = {
            'DOS': {
                'name': 'Denial of Service (DOS)',
                'description': 'Attacks that attempt to make a system or network unavailable by overwhelming it with traffic or requests.',
                'examples': ['SYN Flood', 'UDP Flood', 'Smurf Attack', 'Ping of Death'],
                'indicators': ['High serror_rate', 'Many connections from single IP', 'High packet rate'],
                'mitigation': ['Rate limiting', 'SYN cookies', 'Traffic filtering', 'DDoS protection services']
            },
            'Probe': {
                'name': 'Probe/Scanning',
                'description': 'Reconnaissance attacks that gather information about network topology and vulnerabilities.',
                'examples': ['Port Scan', 'IP Sweep', 'Vulnerability Scan'],
                'indicators': ['Connections to many ports', 'High rerror_rate', 'Connections to many IPs'],
                'mitigation': ['Firewall rules', 'Port knocking', 'IDS alerts', 'Honeypots']
            },
            'R2L': {
                'name': 'Remote to Local (R2L)',
                'description': 'Attacks where an attacker sends packets to a machine over a network to exploit vulnerabilities and gain local access.',
                'examples': ['Password guessing', 'Buffer overflow exploits', 'Social engineering'],
                'indicators': ['Failed login attempts', 'Unusual authentication patterns'],
                'mitigation': ['Strong passwords', 'Account lockout policies', 'Input validation', 'Patching']
            },
            'U2R': {
                'name': 'User to Root (U2R)',
                'description': 'Attacks where an attacker with local access to the machine tries to gain root/admin privileges.',
                'examples': ['Buffer overflow', 'Privilege escalation', 'Rootkit installation'],
                'indicators': ['Unusual process execution', 'Privilege escalation attempts'],
                'mitigation': ['Principle of least privilege', 'Regular patching', 'Host-based IDS', 'Integrity monitoring']
            }
        }

        return attack_info.get(attack_type.upper(), {
            'name': attack_type,
            'description': 'Information not available for this attack type.',
            'examples': [],
            'indicators': [],
            'mitigation': []
        })


# Singleton instance
_chatbot_instance = None


def get_chatbot():
    """Get or create chatbot instance"""
    global _chatbot_instance
    if _chatbot_instance is None:
        _chatbot_instance = SecurityChatbot()
    return _chatbot_instance
