🔍 CheckLinks

CheckLinks is a web-based tool designed to analyze URLs and detect potential phishing or malicious websites.

It combines multiple security checks (WHOIS, SSL, IP reputation, etc.) to provide a simple risk assessment for any given link.

🚀 Features
🔎 URL analysis
🌐 WHOIS lookup (domain age detection)
🔒 SSL certificate validation
🧠 Basic phishing heuristics
🛡️ Integration with threat intelligence (Google Safe Browsing, VirusTotal, AbuseIPDB)

🎭 Brand impersonation detection (e.g. netfl1x.com, ctt-encomendas.com)
⚡ Fast and simple interface
🌍 Live Demo

👉 https://checklinks.site

🛠️ Tech Stack
Backend: Flask (Python)
Frontend: HTML, CSS (Jinja templates)
Deployment: Railway
DNS & Security: Cloudflare
APIs:
AbuseIPDB
VirusTotal

📦 Installation (Local)

git clone https://github.com/luisferreira05/checklinks.git

cd checklinks

python3 -m venv venv

source venv/bin/activate

pip install -r requirements.txt

python projeto/app.py

⚙️ Environment Variables


Create a .env file or configure variables:

ABUSEIPDB_API_KEY=your_key

VT_API_KEY=your_key

GSB_API_KEY=your_key

🧪 Usage

Open the web app

Insert a URL

Get a security analysis with risk indicators

⚠️ Limitations

No link checker is 100% reliable: "low risk" means no warning signs were found, not that the link is safe

Google works to provide the most accurate and up-to-date information about unsafe web resources. However, Google cannot guarantee that its information is comprehensive and error-free: some risky sites may not be identified, and some safe sites may be identified in error.

Shortened links are flagged, but the destination is not followed

WHOIS may fail in some environments
External APIs may have rate limits
This tool is for educational purposes and basic analysis

🧪 Tests

python -m unittest discover -s tests

🔐 Privacy

Links are sent to Google Safe Browsing. Domains are looked up on VirusTotal and WHOIS servers, and site IPs may be looked up on AbuseIPDB. Do not submit private links.

🔒 Security Note

This project is intended for educational and defensive security purposes only.

📈 Future Improvements
Advanced phishing detection (ML / heuristics)

UI/UX improvements

API version of the service


👨‍💻 Author

Luis Ferreira
University of Minho –  Computer Science

⭐ Contribute

Feel free to fork, open issues or submit pull requests.
