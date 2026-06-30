FakeGuard — Static Fake-Software / Scareware Detector
FakeGuard is a lightweight, real-time web dashboard that inspects an uploaded
.exe file and flags signs of fake, cracked, or scareware-style software —
without ever executing the file. It is a beginner/college-project-level
demonstration of static malware analysis techniques used by real antivirus
engines.
Problem Statement
Fake and cracked software installers are a common malware delivery vector.
Attackers disguise malicious executables as legitimate or "free/cracked"
versions of popular software, often bundling them with scareware (fake virus
alerts) to pressure victims into paying or installing further malware.
Manually inspecting an .exe file for these red flags requires specialized
tools and knowledge that most users don't have.
What It Does
FakeGuard runs five independent static checks on an uploaded file:
Digital Signature Check — is the file code-signed by a verified publisher?
Filename Pattern Scan — does the filename contain piracy keywords (crack, keygen, activator, etc.)?
File Size Sanity Check — is the size plausible for a real installer (and, for known software, within its expected range)?
Embedded String Scan — does the file contain scareware/scam language ("your PC is infected," etc.)?
Hash Blacklist Lookup — does the file's SHA-256 hash match a known-bad entry?
Each check contributes to a risk score, which produces a final verdict:
Likely Safe, Suspicious, or Likely Fake, along with a full
breakdown explaining exactly why.
Tech Stack
Backend: Python, Flask, pefile
Frontend: HTML, CSS, vanilla JavaScript, Font Awesome icons, Google Fonts (Space Grotesk, JetBrains Mono, Inter)
Project Structure
Code
Setup & Run
Bash
Then open http://127.0.0.1:5000 in your browser.
Important Limitations
This is a static analysis tool — it inspects file bytes/metadata only and
never executes the file. It cannot verify:
The website/source a file was downloaded from
Whether a file's behavior matches what it claims to do
Dynamic/runtime malicious behavior (requires sandboxed execution, out of scope)
These are documented in-app via an "Awareness Note" shown with every scan
result.
Disclaimer
This project is built for educational purposes (cybersecurity coursework
demonstration). It is not a production-grade antivirus tool and should not be
relied upon as a sole line of defense against malware.