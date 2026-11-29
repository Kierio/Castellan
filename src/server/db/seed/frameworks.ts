// Starter content for the compliance tracker.
//
// Each entry is an identifier plus a short label written for this app. The
// standards' own wording is not reproduced: ISO/IEC 27001 and the CIS Controls
// are licensed documents, so use your organisation's copies for the full text.

export type FrameworkSeed = {
  slug: string;
  name: string;
  version: string;
  description: string;
  groups: { name: string; controls: [ref: string, title: string][] }[];
};

const cyberEssentials: FrameworkSeed = {
  slug: "cyber-essentials",
  name: "Cyber Essentials",
  version: "IT infrastructure requirements",
  description:
    "The five technical control themes of the UK NCSC scheme, broken into checkpoints. References (CE-…) are this app's own; check wording against the current NCSC requirements before assessment.",
  groups: [
    {
      name: "Firewalls",
      controls: [
        ["CE-FW-1", "Every in-scope device sits behind a firewall or equivalent"],
        ["CE-FW-2", "Default firewall admin passwords changed"],
        ["CE-FW-3", "Firewall admin interface not exposed to the internet without MFA or IP restriction"],
        ["CE-FW-4", "Unauthenticated inbound connections blocked by default"],
        ["CE-FW-5", "Inbound rules approved and documented with a business reason"],
        ["CE-FW-6", "Rules removed when no longer needed"],
        ["CE-FW-7", "Software firewall on devices used on untrusted networks"],
      ],
    },
    {
      name: "Secure configuration",
      controls: [
        ["CE-SC-1", "Unneeded user accounts removed or disabled"],
        ["CE-SC-2", "Default and guessable passwords changed"],
        ["CE-SC-3", "Unneeded software and services removed or disabled"],
        ["CE-SC-4", "Auto-run disabled for removable media and downloads"],
        ["CE-SC-5", "Users authenticate before reaching organisational data"],
        ["CE-SC-6", "Device unlock needs a PIN, password or biometric"],
      ],
    },
    {
      name: "Security update management",
      controls: [
        ["CE-SU-1", "All software is licensed and vendor-supported"],
        ["CE-SU-2", "Unsupported software removed or isolated from the internet"],
        ["CE-SU-3", "Automatic updates enabled wherever possible"],
        ["CE-SU-4", "Critical and high-risk updates applied within 14 days"],
      ],
    },
    {
      name: "User access control",
      controls: [
        ["CE-AC-1", "Accounts are created through an approval process"],
        ["CE-AC-2", "Each user has unique credentials"],
        ["CE-AC-3", "Accounts disabled promptly for leavers and role changes"],
        ["CE-AC-4", "MFA on all cloud services and wherever else available"],
        ["CE-AC-5", "Separate admin accounts, used only for admin work"],
        ["CE-AC-6", "Special access privileges removed when no longer needed"],
        ["CE-AC-7", "Password policy covers brute-force protection and quality"],
      ],
    },
    {
      name: "Malware protection",
      controls: [
        ["CE-MP-1", "Anti-malware or application allow-listing on every in-scope device"],
        ["CE-MP-2", "Anti-malware kept up to date"],
        ["CE-MP-3", "Malware prevented from running"],
        ["CE-MP-4", "Connections to known malicious sites blocked"],
        ["CE-MP-5", "Only approved applications can be installed"],
      ],
    },
  ],
};

const cis: FrameworkSeed = {
  slug: "cis-v8-ig1",
  name: "CIS Controls v8 (IG1)",
  version: "v8.1, Implementation Group 1",
  description:
    "The 56 IG1 safeguards: essential cyber hygiene for small and mid-sized organisations. Labels are abbreviated.",
  groups: [
    { name: "1 Enterprise assets", controls: [["1.1", "Enterprise asset inventory"], ["1.2", "Address unauthorised assets"]] },
    { name: "2 Software assets", controls: [["2.1", "Software inventory"], ["2.2", "Authorised software is supported"], ["2.3", "Address unauthorised software"]] },
    { name: "3 Data protection", controls: [["3.1", "Data management process"], ["3.2", "Data inventory"], ["3.3", "Data access control lists"], ["3.4", "Data retention"], ["3.5", "Secure data disposal"], ["3.6", "Encrypt data on end-user devices"]] },
    { name: "4 Secure configuration", controls: [["4.1", "Secure configuration process"], ["4.2", "Secure configuration for network infrastructure"], ["4.3", "Automatic session locking"], ["4.4", "Firewall on servers"], ["4.5", "Firewall on end-user devices"], ["4.6", "Securely manage assets and software"], ["4.7", "Manage default accounts"]] },
    { name: "5 Account management", controls: [["5.1", "Inventory of accounts"], ["5.2", "Unique passwords"], ["5.3", "Disable dormant accounts"], ["5.4", "Dedicated administrator accounts"]] },
    { name: "6 Access control", controls: [["6.1", "Access granting process"], ["6.2", "Access revoking process"], ["6.3", "MFA for externally exposed applications"], ["6.4", "MFA for remote network access"], ["6.5", "MFA for administrative access"]] },
    { name: "7 Vulnerability management", controls: [["7.1", "Vulnerability management process"], ["7.2", "Remediation process"], ["7.3", "Automated operating system patching"], ["7.4", "Automated application patching"]] },
    { name: "8 Audit logs", controls: [["8.1", "Audit log management process"], ["8.2", "Collect audit logs"], ["8.3", "Adequate audit log storage"]] },
    { name: "9 Email and browser", controls: [["9.1", "Only supported browsers and email clients"], ["9.2", "DNS filtering"]] },
    { name: "10 Malware defences", controls: [["10.1", "Deploy anti-malware"], ["10.2", "Automatic signature updates"], ["10.3", "Disable autorun for removable media"]] },
    { name: "11 Data recovery", controls: [["11.1", "Data recovery process"], ["11.2", "Automated backups"], ["11.3", "Protect recovery data"], ["11.4", "Isolated copy of recovery data"]] },
    { name: "12 Network infrastructure", controls: [["12.1", "Network infrastructure kept up to date"]] },
    { name: "14 Awareness and training", controls: [["14.1", "Security awareness programme"], ["14.2", "Recognising social engineering"], ["14.3", "Authentication best practice"], ["14.4", "Data handling best practice"], ["14.5", "Causes of unintentional data exposure"], ["14.6", "Recognising and reporting incidents"], ["14.7", "Spotting and reporting missing updates"], ["14.8", "Dangers of insecure networks"]] },
    { name: "15 Service providers", controls: [["15.1", "Inventory of service providers"]] },
    { name: "17 Incident response", controls: [["17.1", "Designated incident handlers"], ["17.2", "Incident reporting contact details"], ["17.3", "Enterprise incident reporting process"]] },
  ],
};

const iso: FrameworkSeed = {
  slug: "iso-27001",
  name: "ISO/IEC 27001:2022",
  version: "Annex A",
  description:
    "The 93 Annex A control references with short topic labels. Use the standard itself for control wording and your Statement of Applicability.",
  groups: [
    {
      name: "5 Organisational",
      controls: [
        ["A.5.1", "Information security policies"], ["A.5.2", "Roles and responsibilities"], ["A.5.3", "Segregation of duties"],
        ["A.5.4", "Management responsibilities"], ["A.5.5", "Contact with authorities"], ["A.5.6", "Contact with special interest groups"],
        ["A.5.7", "Threat intelligence"], ["A.5.8", "Security in project management"], ["A.5.9", "Inventory of information and assets"],
        ["A.5.10", "Acceptable use"], ["A.5.11", "Return of assets"], ["A.5.12", "Classification of information"],
        ["A.5.13", "Labelling of information"], ["A.5.14", "Information transfer"], ["A.5.15", "Access control"],
        ["A.5.16", "Identity management"], ["A.5.17", "Authentication information"], ["A.5.18", "Access rights"],
        ["A.5.19", "Security in supplier relationships"], ["A.5.20", "Security in supplier agreements"], ["A.5.21", "ICT supply chain security"],
        ["A.5.22", "Monitoring and review of supplier services"], ["A.5.23", "Security for cloud services"], ["A.5.24", "Incident management planning"],
        ["A.5.25", "Assessment of security events"], ["A.5.26", "Response to incidents"], ["A.5.27", "Learning from incidents"],
        ["A.5.28", "Collection of evidence"], ["A.5.29", "Security during disruption"], ["A.5.30", "ICT readiness for business continuity"],
        ["A.5.31", "Legal and contractual requirements"], ["A.5.32", "Intellectual property rights"], ["A.5.33", "Protection of records"],
        ["A.5.34", "Privacy and protection of PII"], ["A.5.35", "Independent review"], ["A.5.36", "Compliance with policies and standards"],
        ["A.5.37", "Documented operating procedures"],
      ],
    },
    {
      name: "6 People",
      controls: [
        ["A.6.1", "Screening"], ["A.6.2", "Terms of employment"], ["A.6.3", "Awareness, education and training"],
        ["A.6.4", "Disciplinary process"], ["A.6.5", "Responsibilities after termination or change"], ["A.6.6", "Confidentiality agreements"],
        ["A.6.7", "Remote working"], ["A.6.8", "Security event reporting"],
      ],
    },
    {
      name: "7 Physical",
      controls: [
        ["A.7.1", "Physical security perimeters"], ["A.7.2", "Physical entry"], ["A.7.3", "Securing offices and facilities"],
        ["A.7.4", "Physical security monitoring"], ["A.7.5", "Physical and environmental threats"], ["A.7.6", "Working in secure areas"],
        ["A.7.7", "Clear desk and clear screen"], ["A.7.8", "Equipment siting and protection"], ["A.7.9", "Assets off-premises"],
        ["A.7.10", "Storage media"], ["A.7.11", "Supporting utilities"], ["A.7.12", "Cabling security"],
        ["A.7.13", "Equipment maintenance"], ["A.7.14", "Secure disposal or re-use"],
      ],
    },
    {
      name: "8 Technological",
      controls: [
        ["A.8.1", "User endpoint devices"], ["A.8.2", "Privileged access rights"], ["A.8.3", "Information access restriction"],
        ["A.8.4", "Access to source code"], ["A.8.5", "Secure authentication"], ["A.8.6", "Capacity management"],
        ["A.8.7", "Protection against malware"], ["A.8.8", "Technical vulnerability management"], ["A.8.9", "Configuration management"],
        ["A.8.10", "Information deletion"], ["A.8.11", "Data masking"], ["A.8.12", "Data leakage prevention"],
        ["A.8.13", "Information backup"], ["A.8.14", "Redundancy of processing facilities"], ["A.8.15", "Logging"],
        ["A.8.16", "Monitoring activities"], ["A.8.17", "Clock synchronisation"], ["A.8.18", "Privileged utility programs"],
        ["A.8.19", "Software installation on operational systems"], ["A.8.20", "Network security"], ["A.8.21", "Security of network services"],
        ["A.8.22", "Segregation of networks"], ["A.8.23", "Web filtering"], ["A.8.24", "Use of cryptography"],
        ["A.8.25", "Secure development life cycle"], ["A.8.26", "Application security requirements"], ["A.8.27", "Secure architecture and engineering"],
        ["A.8.28", "Secure coding"], ["A.8.29", "Security testing in development"], ["A.8.30", "Outsourced development"],
        ["A.8.31", "Separation of environments"], ["A.8.32", "Change management"], ["A.8.33", "Test information"],
        ["A.8.34", "Protection during audit testing"],
      ],
    },
  ],
};

const csf: FrameworkSeed = {
  slug: "nist-csf-2",
  name: "NIST CSF 2.0",
  version: "Categories",
  description: "The 22 categories of the NIST Cybersecurity Framework 2.0, grouped by function.",
  groups: [
    { name: "Govern", controls: [["GV.OC", "Organisational context"], ["GV.RM", "Risk management strategy"], ["GV.RR", "Roles, responsibilities and authorities"], ["GV.PO", "Policy"], ["GV.OV", "Oversight"], ["GV.SC", "Supply chain risk management"]] },
    { name: "Identify", controls: [["ID.AM", "Asset management"], ["ID.RA", "Risk assessment"], ["ID.IM", "Improvement"]] },
    { name: "Protect", controls: [["PR.AA", "Identity management, authentication and access control"], ["PR.AT", "Awareness and training"], ["PR.DS", "Data security"], ["PR.PS", "Platform security"], ["PR.IR", "Technology infrastructure resilience"]] },
    { name: "Detect", controls: [["DE.CM", "Continuous monitoring"], ["DE.AE", "Adverse event analysis"]] },
    { name: "Respond", controls: [["RS.MA", "Incident management"], ["RS.AN", "Incident analysis"], ["RS.CO", "Incident response reporting and communication"], ["RS.MI", "Incident mitigation"]] },
    { name: "Recover", controls: [["RC.RP", "Incident recovery plan execution"], ["RC.CO", "Incident recovery communication"]] },
  ],
};

export const FRAMEWORK_SEEDS: FrameworkSeed[] = [cyberEssentials, cis, iso, csf];
