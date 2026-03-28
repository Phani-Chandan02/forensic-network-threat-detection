from google.genai import Client
import os
from dotenv import load_dotenv

load_dotenv()

client = Client(api_key=os.getenv("GEMINI_API_KEY"))

def generate_forensic_summary(df):

    prompt = f"""
You are a cyber forensics expert.

Analyze the following forensic network report and summarize:

1. Suspicious flows
2. Possible covert communication
3. Potential attack patterns
4. Key forensic insights

Report:
{df.to_string(index=False)}
"""

    try:
        response = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=prompt
        )

        return response.text

    except Exception as e:
        return f"""
⚠️ Gemini API quota exceeded or unavailable.

Fallback forensic summary:

Total flows analyzed: {len(df)}

High threat flows: {len(df[df['Threat_Level']=='HIGH'])}
Medium threat flows: {len(df[df['Threat_Level']=='MEDIUM'])}
Low threat flows: {len(df[df['Threat_Level']=='LOW'])}

The analysis detected suspicious flows based on entropy,
timing variance, encryption patterns, and ML anomaly detection.

Investigators should further examine HIGH threat flows.
"""