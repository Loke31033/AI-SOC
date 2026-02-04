"""
AI SOC Copilot
==============
LLM-powered analyst assistant for incident triage and response.

Capabilities:
- Plain-English incident summaries
- Investigation step recommendations
- Threat actor TTPs (MITRE ATT&CK)
- Response playbook generation
- Root cause analysis
"""

import os
import json
from typing import Dict, List, Optional
import logging

# Support for multiple LLM providers
try:
    import anthropic
    ANTHROPIC_AVAILABLE = True
except ImportError:
    ANTHROPIC_AVAILABLE = False

try:
    import openai
    OPENAI_AVAILABLE = True
except ImportError:
    OPENAI_AVAILABLE = False

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class SOCCopilot:
    """AI-powered SOC analyst assistant."""
    
    def __init__(self, provider: str = 'anthropic', api_key: str = None):
        """
        Initialize SOC Copilot.
        
        Args:
            provider: 'anthropic' or 'openai'
            api_key: API key (or uses environment variable)
        """
        self.provider = provider.lower()
        
        if self.provider == 'anthropic':
            if not ANTHROPIC_AVAILABLE:
               logger.warning("Anthropic SDK not installed. Using mock responses.")
               self.client = None
               return

            
            api_key = api_key or os.getenv('ANTHROPIC_API_KEY')
            if not api_key:
                logger.warning("No Anthropic API key found. Copilot will use mock responses.")
                self.client = None
            else:
                self.client = anthropic.Anthropic(api_key=api_key)
        
        elif self.provider == 'openai':
            if not OPENAI_AVAILABLE:
                raise ImportError("openai package not installed. Run: pip install openai")
            
            api_key = api_key or os.getenv('OPENAI_API_KEY')
            if not api_key:
                logger.warning("No OpenAI API key found. Copilot will use mock responses.")
                self.client = None
            else:
                openai.api_key = api_key
                self.client = openai
        
        else:
            raise ValueError(f"Unknown provider: {provider}. Use 'anthropic' or 'openai'")
    
    def analyze_incident(self, incident: Dict) -> Dict:
        """
        Comprehensive incident analysis.
        
        Args:
            incident: Incident dictionary with details
        
        Returns:
            Analysis with summary, investigation steps, and recommendations
        """
        logger.info(f"Analyzing incident: {incident.get('incident_id', 'Unknown')}")
        
        # Build analysis prompt
        prompt = self._build_incident_prompt(incident)
        
        # Get LLM response
        if self.client is None:
            response = self._mock_analysis(incident)
        else:
            response = self._query_llm(prompt)
        
        # Parse response into structured format
        analysis = self._parse_analysis(response, incident)
        
        return analysis
    
    def _build_incident_prompt(self, incident: Dict) -> str:
        """Build detailed prompt for incident analysis."""
        
        prompt = f"""You are a senior SOC analyst. Analyze this security incident and provide actionable guidance.

INCIDENT DETAILS:
ID: {incident.get('incident_id', 'N/A')}
Pattern: {incident.get('pattern_name', 'Unknown')}
MITRE ATT&CK: {incident.get('mitre_id', 'N/A')}
Severity: {incident.get('severity', 'Unknown')}
Risk Score: {incident.get('risk_score', 0)}/100

User: {incident.get('user', 'Unknown')}
Timeline: {incident.get('start_time', 'N/A')} to {incident.get('end_time', 'N/A')}
Duration: {incident.get('duration_minutes', 0):.0f} minutes
Event Count: {incident.get('event_count', 0)}

Description: {incident.get('description', 'No description')}

EVENT SEQUENCE:
"""
        
        # Add event details if available
        events = incident.get('events', [])
        for i, event in enumerate(events[:10], 1):  # Limit to 10 events
            prompt += f"\n{i}. [{event.get('timestamp', 'N/A')}] {event.get('event_type', 'unknown')}"
            prompt += f" - {event.get('message', '')[:100]}"
        
        prompt += """

Please provide:

1. EXECUTIVE SUMMARY (2-3 sentences)
   - What happened
   - Why it's concerning
   - Potential impact

2. TECHNICAL ANALYSIS
   - Attack vector
   - Indicators of Compromise (IOCs)
   - Threat actor TTPs (if identifiable)

3. INVESTIGATION STEPS (Prioritized)
   - Step 1: [Most critical action]
   - Step 2: [Next priority]
   - Step 3: [Follow-up checks]
   (Provide 5-7 specific, actionable steps)

4. RECOMMENDED RESPONSE ACTIONS (Immediate)
   - Containment measures
   - Evidence preservation
   - Communication requirements

5. THREAT INTELLIGENCE
   - Similar known attacks
   - Threat actor campaigns (if applicable)
   - Industry trends

6. RISK ASSESSMENT
   - Likelihood of data compromise
   - Potential business impact
   - Urgency level (1-5)

Format your response clearly with headers.
"""
        
        return prompt
    
    def _query_llm(self, prompt: str) -> str:
        """Query the LLM with the prompt."""
        
        try:
            if self.provider == 'anthropic':
                message = self.client.messages.create(
                    model="claude-sonnet-4-5-20250929",
                    max_tokens=2000,
                    messages=[
                        {"role": "user", "content": prompt}
                    ]
                )
                return message.content[0].text
            
            elif self.provider == 'openai':
                response = self.client.ChatCompletion.create(
                    model="gpt-4",
                    messages=[
                        {"role": "system", "content": "You are a senior SOC analyst."},
                        {"role": "user", "content": prompt}
                    ],
                    max_tokens=2000,
                    temperature=0.7
                )
                return response.choices[0].message.content
        
        except Exception as e:
            logger.error(f"LLM query failed: {e}")
            return self._mock_analysis_text(prompt)
    
    def _mock_analysis(self, incident: Dict) -> str:
        """Generate mock analysis when no API key is available."""
        return self._mock_analysis_text("")
    
    def _mock_analysis_text(self, prompt: str) -> str:
        """Mock LLM response for testing."""
        return """
1. EXECUTIVE SUMMARY
This incident represents a potential credential compromise followed by privilege escalation. The attacker successfully authenticated after multiple failed attempts, then immediately escalated privileges, suggesting either credential stuffing or a compromised account being used for lateral movement.

2. TECHNICAL ANALYSIS
Attack Vector: Credential-based attack with privilege escalation
IOCs: 
- Multiple failed login attempts from external IP
- Successful authentication within correlation window
- Immediate privilege escalation post-login
- Access to administrative functions

Threat Actor TTPs: Matches MITRE T1110 (Brute Force) and T1548 (Abuse Elevation Control Mechanism)

3. INVESTIGATION STEPS
Step 1: Immediately disable the compromised user account to prevent further unauthorized access
Step 2: Review authentication logs for the past 7 days to identify all sessions by this user
Step 3: Check for any file modifications, downloads, or data exfiltration during the incident window
Step 4: Examine privilege escalation logs to determine what administrative actions were performed
Step 5: Correlate source IPs with threat intelligence feeds to identify known malicious infrastructure
Step 6: Interview the legitimate account owner to verify authorized activity
Step 7: Scan the accessed systems for persistence mechanisms (scheduled tasks, new accounts, backdoors)

4. RECOMMENDED RESPONSE ACTIONS
Containment:
- Disable affected user account immediately
- Force password reset for user and related service accounts
- Revoke any elevated privileges granted during incident
- Block source IP addresses at firewall

Evidence Preservation:
- Capture memory dump from affected systems
- Preserve authentication and privilege escalation logs
- Document timeline of events with screenshots

Communication:
- Notify CISO and incident response team
- Prepare user notification (potential account compromise)
- Document all actions in incident tracking system

5. THREAT INTELLIGENCE
This pattern aligns with recent credential stuffing campaigns observed across multiple organizations. Similar TTPs have been attributed to financially-motivated threat actors targeting corporate credentials for initial access, followed by privilege escalation for ransomware deployment or data theft.

6. RISK ASSESSMENT
Likelihood of Data Compromise: HIGH (7/10)
- User had elevated access during incident
- Time window sufficient for data staging

Potential Business Impact: SEVERE
- Possible unauthorized access to sensitive systems
- Regulatory compliance concerns (access logging, data protection)
- Reputational risk if data breach confirmed

Urgency Level: 5/5 (CRITICAL - Immediate response required)
Recommended: Escalate to Incident Response Team, initiate full forensic investigation
"""
    
    def _parse_analysis(self, response: str, incident: Dict) -> Dict:
        """Parse LLM response into structured format."""
        
        analysis = {
            'incident_id': incident.get('incident_id'),
            'timestamp': str(incident.get('start_time')),
            'raw_analysis': response,
            'executive_summary': self._extract_section(response, 'EXECUTIVE SUMMARY'),
            'technical_analysis': self._extract_section(response, 'TECHNICAL ANALYSIS'),
            'investigation_steps': self._extract_list(response, 'INVESTIGATION STEPS'),
            'response_actions': self._extract_section(response, 'RECOMMENDED RESPONSE'),
            'threat_intelligence': self._extract_section(response, 'THREAT INTELLIGENCE'),
            'risk_assessment': self._extract_section(response, 'RISK ASSESSMENT'),
            'urgency': self._extract_urgency(response)
        }
        
        return analysis
    
    def _extract_section(self, text: str, section_name: str) -> str:
        """Extract a section from the response."""
        lines = text.split('\n')
        in_section = False
        section_lines = []
        
        for line in lines:
            if section_name.upper() in line.upper():
                in_section = True
                continue
            
            if in_section:
                # Stop at next numbered section
                if line.strip() and line.strip()[0].isdigit() and '. ' in line:
                    break
                section_lines.append(line)
        
        return '\n'.join(section_lines).strip()
    
    def _extract_list(self, text: str, section_name: str) -> List[str]:
        """Extract a list of items from a section."""
        section = self._extract_section(text, section_name)
        lines = section.split('\n')
        
        items = []
        for line in lines:
            line = line.strip()
            if line.startswith('Step') or line.startswith('-') or line.startswith('•'):
                items.append(line)
        
        return items
    
    def _extract_urgency(self, text: str) -> int:
        """Extract urgency level from text."""
        import re
        match = re.search(r'Urgency Level:\s*(\d)', text, re.IGNORECASE)
        if match:
            return int(match.group(1))
        return 3  # Default medium urgency
    
    def generate_playbook(self, incident: Dict) -> str:
        """
        Generate incident response playbook.
        
        Args:
            incident: Incident dictionary
        
        Returns:
            Formatted playbook as string
        """
        analysis = self.analyze_incident(incident)
        
        playbook = f"""
╔══════════════════════════════════════════════════════════════════════╗
║                    INCIDENT RESPONSE PLAYBOOK                        ║
║                    {incident.get('incident_id', 'N/A'):^52}            ║
╚══════════════════════════════════════════════════════════════════════╝

📋 INCIDENT OVERVIEW
──────────────────────────────────────────────────────────────────────
Pattern:    {incident.get('pattern_name', 'Unknown')}
Severity:   {incident.get('severity', 'Unknown')} | Risk: {incident.get('risk_score', 0):.0f}/100
User:       {incident.get('user', 'Unknown')}
Detected:   {incident.get('start_time', 'N/A')}
Urgency:    {analysis.get('urgency', 3)}/5

📊 EXECUTIVE SUMMARY
──────────────────────────────────────────────────────────────────────
{analysis.get('executive_summary', 'Analysis pending...')}

🔍 INVESTIGATION STEPS
──────────────────────────────────────────────────────────────────────
"""
        
        for step in analysis.get('investigation_steps', []):
            playbook += f"{step}\n"
        
        playbook += f"""
🛡️ RESPONSE ACTIONS
──────────────────────────────────────────────────────────────────────
{analysis.get('response_actions', 'No specific actions recommended')}

⚠️ RISK ASSESSMENT
──────────────────────────────────────────────────────────────────────
{analysis.get('risk_assessment', 'Risk assessment pending...')}

🌐 THREAT INTELLIGENCE
──────────────────────────────────────────────────────────────────────
{analysis.get('threat_intelligence', 'No threat intelligence available')}

═══════════════════════════════════════════════════════════════════════
Generated by AI-SOC Copilot | Verify all recommendations before action
═══════════════════════════════════════════════════════════════════════
"""
        
        return playbook

def run_soc_copilot():
    """
    Run SOC Copilot on correlated incidents and generate analysis & playbooks.
    """
    incidents_path = "data/processed_logs/incidents.json"
    output_path = "data/processed_logs/soc_copilot_report.txt"

    if not os.path.exists(incidents_path):
        raise FileNotFoundError(
            f"{incidents_path} not found. Run attack_chain.py first."
        )

    with open(incidents_path, "r") as f:
        incidents = json.load(f)

    if not incidents:
        print("No incidents available for analysis.")
        return

    copilot = SOCCopilot(provider="anthropic", api_key=None)  # will fallback to mock if no key

    report_lines = []
    report_lines.append("=" * 80)
    report_lines.append("AI-SOC COPILOT – INCIDENT ANALYSIS REPORT")
    report_lines.append("=" * 80)

    for idx, incident in enumerate(incidents, 1):
        report_lines.append(f"\nINCIDENT {idx}")
        report_lines.append("-" * 80)

        analysis = copilot.analyze_incident(incident)
        playbook = copilot.generate_playbook(incident)

        report_lines.append(playbook)
        report_lines.append("-" * 80)

    report_text = "\n".join(report_lines)

    with open(output_path, "w") as f:
        f.write(report_text)

    print(f"✓ SOC Copilot report generated: {output_path}")



if __name__ == "__main__":
    try:
        run_soc_copilot()
    except Exception:
        logger.error("SOC Copilot execution failed", exc_info=True)

