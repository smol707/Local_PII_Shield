"""Synthetic resume generators for the Local PII Shield demo and evaluation."""
from faker import Faker
import random, json
from pathlib import Path
from docx import Document
from reportlab.lib.pagesizes import LETTER
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from xml.sax.saxutils import escape

fake = Faker("en_CA")
SKILLS = ["Python", "Cybersecurity", "SIEM", "Incident Response", "Splunk",
          "Network Security", "Linux", "Threat Intelligence", "PowerShell",
          "Vulnerability Management", "Cloud Security", "Digital Forensics"]


def _write_docx(text: str, path: Path, heading: str):
    doc = Document()
    doc.add_heading(heading, 0)
    for line in text.splitlines():
        doc.add_paragraph(line)
    doc.save(path)


def _write_pdf(text: str, path: Path, heading: str):
    pdf = SimpleDocTemplate(str(path), pagesize=LETTER, rightMargin=48, leftMargin=48,
                            topMargin=48, bottomMargin=48)
    styles = getSampleStyleSheet()
    story = [Paragraph(escape(heading), styles["Title"]), Spacer(1, 10)]
    for line in text.splitlines():
        story.append(Paragraph(escape(line) if line.strip() else "&nbsp;", styles["BodyText"]))
        story.append(Spacer(1, 5))
    pdf.build(story)


def generate_corpus(count=30, output_dir="data/synthetic", seed=1409430):
    """Generate a TXT-only labelled corpus for repeatable A/B/C evaluation."""
    # Own Faker instance: the demo generator calls fake.seed_instance(), which would otherwise
    # detach the shared instance from Faker.seed() and make this corpus differ between runs.
    random.seed(seed)
    corpus_fake = Faker("en_CA")
    corpus_fake.seed_instance(seed)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    # Remove stale multi-format files from earlier generator versions.
    for stale in list(out.glob("synthetic_resume_*.docx")) + list(out.glob("synthetic_resume_*.pdf")):
        stale.unlink(missing_ok=True)
    records = []
    for i in range(count):
        name = corpus_fake.name()
        email = f"candidate{i+1:03d}@example.test"
        phone = f"416-555-{1000+i:04d}"
        postal = corpus_fake.postalcode().upper()
        city = corpus_fake.city()
        skills = random.sample(SKILLS, k=random.randint(3, 6))
        role = random.choice(["Security Analyst", "SOC Analyst", "Cloud Security Associate",
                             "Digital Forensics Technician", "Threat Intelligence Analyst"])
        resume = (
            f"Name: {name}\nEmail: {email}\nPhone: {phone}\n"
            f"Location: {city}, ON {postal}\n"
            f"LinkedIn: https://linkedin.com/in/synthetic-candidate-{i+1:03d}\n"
            f"Target Role: {role}\n"
            f"Professional Summary: Cybersecurity professional with {random.randint(1, 8)} years of experience.\n"
            f"Skills: {', '.join(skills)}\n"
            f"Experience: Supported incident response, SIEM monitoring, vulnerability management, and reporting.\n"
            f"Education: Diploma or degree in Information Technology or Cybersecurity.\n"
        )
        spans = []
        for value, label in [(name, "PERSON"), (email, "EMAIL_ADDRESS"),
                             (phone, "CA_PHONE"), (postal, "CA_POSTAL_CODE"),
                             (f"https://linkedin.com/in/synthetic-candidate-{i+1:03d}", "PROFILE_URL")]:
            start = resume.index(value)
            spans.append({"start": start, "end": start + len(value), "text": value, "label": label})
        filename = f"synthetic_resume_{i+1:03d}.txt"
        (out / filename).write_text(resume, encoding="utf-8")
        records.append({"filename": filename, "text": resume, "spans": spans,
                        "utility_terms": skills})
    (out / "labels.json").write_text(json.dumps(records, indent=2), encoding="utf-8")
    return records



def generate_demo_resumes(count=30, output_dir="data/synthetic", seed=None):
    """Create distinct fictional candidates, each saved in one randomly selected format."""
    fake.seed_instance(seed)
    fake.unique.clear()
    rng = random.Random(seed)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    # Each row has its own role, skill set, work focus and project.
    profiles = [
        ("SOC Analyst", ["Splunk", "Sentinel", "Windows Event Logs", "MITRE ATT&CK"], "triaged endpoint and identity alerts, documented escalation evidence and tuned SIEM detections", "built a home-lab detection pack for suspicious PowerShell activity"),
        ("Cloud Security Analyst", ["Azure Security", "AWS IAM", "Terraform", "CloudTrail"], "reviewed cloud permissions, corrected excessive privileges and introduced policy-as-code checks", "created a cloud posture dashboard using fictional tenant data"),
        ("Digital Forensics Associate", ["Autopsy", "Volatility", "Evidence Handling", "Chain of Custody"], "collected endpoint artefacts in lab exercises and maintained evidence logs and hash records", "prepared a mock case file with hashes and an event timeline"),
        ("Threat Intelligence Analyst", ["STIX 2.1", "MITRE ATT&CK", "OSINT", "YARA"], "correlated indicators, mapped behaviours to ATT&CK and produced intelligence notes", "built a fictional STIX bundle and relationship graph"),
        ("Network Security Technician", ["Wireshark", "Cisco", "Firewalls", "VLANs"], "reviewed firewall requests, validated network paths and documented segmentation changes", "designed a segmented small-office network in a virtual lab"),
        ("Incident Response Coordinator", ["Incident Response", "NIST 800-61", "EDR", "Root Cause Analysis"], "coordinated response checklists, maintained incident timelines and tracked remediation owners", "wrote a response playbook for a simulated ransomware event"),
        ("GRC Analyst", ["NIST CSF", "ISO 27001", "Risk Registers", "Audit Evidence"], "mapped security controls to evidence, updated risk registers and supported internal reviews", "created a sample control-assessment workbook"),
        ("Penetration Testing Associate", ["Burp Suite", "Nmap", "OWASP Top 10", "Kali Linux"], "performed lab-based web assessments and documented reproducible findings and mitigations", "tested a deliberately vulnerable web application in an isolated lab"),
        ("Security Awareness Specialist", ["Security Training", "Phishing Awareness", "Learning Design", "Metrics"], "created awareness modules, coordinated simulated exercises and summarized completion metrics", "designed a security-awareness campaign for a fictional company"),
        ("IAM Analyst", ["Entra ID", "Active Directory", "MFA", "RBAC"], "reviewed access entitlements, supported account lifecycle tasks and tracked exceptions", "modelled role-based access for a fictional department"),
        ("Vulnerability Management Analyst", ["Tenable", "Qualys", "CVSS", "Patch Management"], "validated scan findings, coordinated patch windows and reported remediation progress", "built a risk-ranked remediation tracker"),
        ("Endpoint Security Administrator", ["Defender", "Intune", "EDR", "Windows Hardening"], "maintained endpoint baselines, investigated alerts and coordinated compliance updates", "created a workstation security baseline checklist"),
        ("Security Data Analyst", ["Python", "Pandas", "SQL", "Power BI"], "cleaned event datasets, developed operational dashboards and highlighted anomalous trends", "built a dashboard from synthetic authentication events"),
        ("Application Security Analyst", ["SAST", "DAST", "OWASP", "Threat Modeling"], "reviewed application findings with developers and tracked fixes through test environments", "created a threat model for a fictional customer portal"),
        ("Linux Systems Security Analyst", ["Linux", "Bash", "SSH", "SELinux"], "applied server hardening guidance, reviewed authentication logs and maintained configuration records", "automated a Linux configuration audit in a virtual machine"),
        ("SOC Automation Developer", ["Python", "REST APIs", "SOAR", "JSON"], "developed enrichment scripts and standardized alert context for analyst review", "built a mock alert-enrichment workflow"),
        ("Privacy Operations Analyst", ["PIA", "Data Mapping", "PIPEDA", "Records Management"], "maintained data-flow records, reviewed access requests and supported privacy assessments", "mapped a fictional applicant-data lifecycle and retention schedule"),
        ("Digital Evidence Technician", ["Forensic Imaging", "Hashing", "Autopsy", "Evidence Logs"], "documented forensic acquisitions, verified hashes and maintained controlled evidence records", "prepared a practice evidence register"),
        ("Security Architect Associate", ["Zero Trust", "Architecture Diagrams", "Cloud Security", "Threat Modeling"], "supported design reviews and documented security requirements for cloud workloads", "drafted a reference architecture for a hybrid environment"),
        ("Email Security Analyst", ["SPF", "DKIM", "DMARC", "Phishing Analysis"], "investigated suspicious messages and tuned anti-phishing and domain-authentication controls", "configured sample SPF, DKIM and DMARC records in a lab domain"),
        ("OT Security Associate", ["ICS Security", "OT Networks", "Asset Discovery", "IEC 62443"], "documented lab asset inventories and reviewed segmentation recommendations for test networks", "created an OT network zone-and-conduit diagram"),
        ("Security Project Coordinator", ["Project Planning", "Risk Tracking", "Agile", "Documentation"], "maintained delivery plans, tracked security dependencies and prepared status reports", "coordinated a simulated endpoint rollout"),
        ("Threat Hunting Associate", ["KQL", "Sigma", "EDR", "MITRE ATT&CK"], "created hunt queries, reviewed endpoint telemetry and documented investigation outcomes", "developed a hunt hypothesis for unusual account creation"),
        ("Security Compliance Coordinator", ["SOC 2", "ISO 27001", "Control Testing", "Evidence Collection"], "coordinated evidence requests and tracked corrective actions across control owners", "built an audit evidence index for a fictional SaaS provider"),
        ("Cloud Operations Security Associate", ["AWS", "Azure", "Containers", "Kubernetes"], "supported cloud deployment checks and reviewed container and identity configurations", "deployed a sample container workload with restricted permissions"),
        ("Malware Analysis Trainee", ["YARA", "Strings Analysis", "Sandboxing", "IOC Extraction"], "reviewed harmless training samples in an isolated lab and documented observable indicators", "prepared a report from a benign educational sample"),
        ("Business Continuity Analyst", ["BIA", "Disaster Recovery", "BCP", "Tabletop Exercises"], "updated recovery procedures and documented lessons from simulated continuity exercises", "designed a tabletop scenario for a fictional service outage"),
        ("Security Support Engineer", ["Troubleshooting", "Endpoint Tools", "Networking", "PowerShell"], "resolved endpoint and access issues, escalated security events and improved support runbooks", "wrote a troubleshooting guide for endpoint agent health"),
        ("Fraud and Abuse Analyst", ["SQL", "Pattern Analysis", "Case Review", "Python"], "reviewed synthetic account events, documented patterns and escalated cases for human review", "analyzed a synthetic dataset of account takeover signals"),
        ("Security Research Assistant", ["Research Methods", "Python", "Technical Writing", "Experiment Design"], "prepared reproducible lab notes and summarized defensive research findings", "compared defensive detection approaches using controlled sample data"),
        ("Identity Security Engineer", ["Okta", "SAML", "OAuth 2.0", "Conditional Access"], "implemented identity lifecycle controls, reviewed federation configurations and investigated authentication anomalies", "designed a secure single-sign-on workflow with test policies and audit evidence"),
    ]

    cities = ["Toronto", "Ottawa", "Waterloo", "Hamilton", "London", "Kingston", "Mississauga", "Guelph", "Kitchener", "Windsor",
              "Barrie", "Burlington", "Oshawa", "Markham", "Richmond Hill", "Cambridge", "Sudbury", "Peterborough", "Brantford",
              "Thunder Bay", "North Bay", "Whitby", "Ajax", "Oakville", "Vaughan", "Sarnia", "Stratford", "Belleville", "Niagara Falls", "St. Catharines"]
    education = [
        "BSc, Information Technology — Example University", "Advanced Diploma, Cybersecurity — Example College",
        "Graduate Certificate, Security Operations — Example Polytechnic", "BEng, Computer Engineering — Example University",
        "Diploma, Network Engineering — Example Institute"
    ]
    employers = ["CedarShield Security", "Northwind Cloud Works", "Blue Cedar Cyber Lab", "Maple Lantern Intelligence",
                 "Granite Bridge Networks", "Silver Pine Response", "Harbourline Advisory", "Red Maple Testing Group",
                 "BrightPath Digital Safety", "Evergreen Identity Services"]
    previous_roles = ["IT Support Analyst", "Junior Systems Technician", "Technical Support Associate",
                      "Network Operations Assistant", "Security Operations Intern"]
    previous_employers = ["Pioneer Digital", "Cobalt Ridge Systems", "Juniper Trail Tech", "Harbourstone Services", "Aspen Gate Solutions"]
    certifications = [
        "CompTIA Security+ (fictional training record)", "Microsoft SC-200 learning pathway (fictional)",
        "AWS Cloud Practitioner coursework (fictional)", "Cisco CyberOps Associate preparation (fictional)",
        "GIAC-style incident handling lab (fictional; not a real certification)",
        "ISO 27001 Foundation workshop (fictional)", "Splunk Core User training (fictional)",
        "Python automation portfolio (fictional)", "Digital forensics evidence-handling workshop (fictional)",
        "Kubernetes security fundamentals (fictional)"
    ]
    accomplishments = [
        "reduced the mock alert queue by 18% through duplicate-event tuning",
        "documented 24 control checks and mapped each to supporting evidence",
        "completed 16 forensic exercises with repeatable hash verification",
        "built 9 reusable detection queries and documented their test cases",
        "reviewed 35 synthetic cloud permissions and recorded least-privilege changes",
        "prepared 12 investigation playbooks for a simulated operations team",
        "improved a fictional asset inventory from 70% to 94% coverage",
        "created 6 dashboards for operational visibility using generated data",
        "validated 21 vulnerability findings and tracked remediation status",
        "produced 8 threat-intelligence briefs using fictional indicators"
    ]
    education_details = [
        "BSc, Computer Science — Example University; focus: networks and secure software",
        "Advanced Diploma, Cybersecurity — Example College; focus: SOC operations",
        "Graduate Certificate, Cloud Security — Example Polytechnic; capstone: identity controls",
        "BEng, Computer Engineering — Example University; focus: embedded and network systems",
        "Diploma, Network Engineering — Example Institute; focus: routing and infrastructure"
    ]

    for old in out.glob("resume_*"):
        if old.is_file():
            old.unlink()

    generated = []
    for i, (role, skills, task, project) in enumerate(profiles[:count], start=1):
        name = fake.unique.name()
        city = cities[i-1]
        email = f"candidate{i:02d}@example.test"
        phone = f"416-555-{1000+i:04d}"
        postal = fake.unique.postalcode().upper()
        start_year = 2018 + (i % 7)
        prior_role = previous_roles[i % len(previous_roles)]
        employer = f"{employers[(i-1) % len(employers)]} — fictional team {i:02d}"
        previous_employer = f"{previous_employers[i % len(previous_employers)]} — fictional unit {i:02d}"
        summary_focus = [
            "supporting security operations, technical investigations and documented improvement",
            "strengthening access controls, monitoring coverage and incident readiness",
            "translating technical findings into clear remediation plans for operations teams",
            "automating routine security checks and improving alert quality",
            "supporting audits, evidence collection and control testing",
            "hardening infrastructure and coordinating vulnerability remediation",
        ]
        summary = (f"Fictional {role} with {1 + (i % 8)} years of experience "
                   f"{summary_focus[i % len(summary_focus)]}.")
        certification = f"{certifications[(i * 3) % len(certifications)]}; portfolio record LAB-{i:02d}"
        accomplishment = f"{accomplishments[(i * 7) % len(accomplishments)]} in fictional exercise CASE-{i:02d}"
        education_item = (f"{education_details[(i * 2) % len(education_details)]}; "
                          f"specialization: {skills[(i+2) % len(skills)]}; capstone cohort {i:02d}")
        lines = [
            name, role, f"Email: {email} | Phone: {phone}", f"Location: {city}, ON {postal}",
            f"Profile: https://example.test/profiles/candidate-{i:02d}", "",
            "PROFESSIONAL SUMMARY", summary, "", "CORE SKILLS", ", ".join(skills), "",
            "PROFESSIONAL EXPERIENCE",
            f"{employer} (fictional) — {role}, {start_year}–Present",
            f"{task.capitalize()}.",
            f"Selected achievement: {accomplishment}.",
            f"{previous_employer} (fictional) — {prior_role}, {start_year-2}–{start_year}",
            f"Supported {2+i%6} internal workstreams, maintained technical records and collaborated with {2+i%4} colleagues on service improvements.",
            "", "EDUCATION", education_item, "",
            "CERTIFICATIONS & PROFESSIONAL DEVELOPMENT", certification,
            f"Additional learning: {1+i%4} practical labs in {skills[(i+1) % len(skills)]}.", "",
            "SELECTED PROJECT", f"{project.capitalize()}.",
            f"Project outcome: documented {3+i%9} test cases and presented findings to a fictional technical review group.",
            "", "ADDITIONAL INFORMATION",
            f"Professional development: completed {2+i%5} role-related workshops and practical lab exercises.",
            "References available upon request."
        ]
        text = "\n".join(lines)
        base = f"resume_{i:02d}"
        # Choose one format per profile so the combined library contains a random mix.
        fmt, ext = rng.choice([("TXT", ".txt"), ("DOCX", ".docx"), ("PDF", ".pdf")])
        path = out / f"{base}{ext}"
        if fmt == "TXT":
            path.write_text(text, encoding="utf-8")
        elif fmt == "DOCX":
            _write_docx(text, path, f"Resume {i} — Synthetic Candidate")
        else:
            _write_pdf(text, path, f"Resume {i} — Synthetic Candidate")
        paths = {fmt: str(path)}
        generated.append({
            "label": f"Resume {i}", "number": i, "format": fmt,
            "formats": [fmt], "files": paths,
            "filenames": {fmt: path.name},
            "name": name, "role": role, "summary": summary, "skills": skills,
            "text": text, "email": email, "phone": phone, "city": city,
            "education": education_item, "employer": employer, "certification": certification, "achievement": accomplishment
        })
    return generated


if __name__ == "__main__":
    generated = generate_corpus()
    demo = generate_demo_resumes()
    print(f"Generated {len(generated)} labelled TXT evaluation resumes.")
    print(f"Generated {len(demo)} unique demo resumes in a random mix of TXT, DOCX and PDF ({len(demo)} files).")
