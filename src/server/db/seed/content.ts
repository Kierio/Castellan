import type { Cadence } from "@/server/domain/tasks";

// ── Incident response playbooks ────────────────────────────────────────

type Step = { phase: string; title: string; detail: string };
export type PlaybookSeed = { slug: string; name: string; summary: string; steps: Step[] };

const s = (phase: string, title: string, detail: string): Step => ({ phase, title, detail });

export const PLAYBOOK_SEEDS: PlaybookSeed[] = [
  {
    slug: "phishing",
    name: "Phishing email",
    summary: "A user reported or clicked a suspicious email.",
    steps: [
      s("Identify", "Get the original message", "Obtain the email as an attachment or from quarantine. Record sender, subject, links and attachment hashes."),
      s("Identify", "Find every recipient", "Search Defender (Explorer / message trace) for the same sender, subject or URL across all mailboxes."),
      s("Identify", "Establish who interacted", "Check URL click data and attachment detonation results. List users who clicked, opened or replied."),
      s("Contain", "Remove the message", "Soft-delete or purge the email from all mailboxes and block the sender, domain and URLs."),
      s("Contain", "Reset exposed credentials", "For anyone who entered credentials: reset the password, revoke sessions and re-register MFA."),
      s("Eradicate", "Check for mailbox abuse", "Look for new inbox rules, forwarding addresses, OAuth app consents and unusual sign-ins on affected accounts."),
      s("Eradicate", "Scan affected devices", "Run a full Defender scan on devices where an attachment was opened."),
      s("Recover", "Confirm normal service", "Verify the accounts sign in cleanly and no malicious rules remain."),
      s("Review", "Tell the reporter and staff", "Thank the reporter. If the campaign was broad, send a short awareness note."),
      s("Review", "Record lessons", "Note what let the email through and any filtering or training change needed."),
    ],
  },
  {
    slug: "malware",
    name: "Malware on an endpoint",
    summary: "Defender detected or blocked malicious software on a device.",
    steps: [
      s("Identify", "Confirm the detection", "Review the alert story in Defender: file, process tree, user and whether it was blocked or only detected."),
      s("Contain", "Isolate the device", "Use Defender device isolation if the malware ran or the outcome is unclear."),
      s("Identify", "Scope other devices", "Search for the file hash, domain and IPs across the estate with advanced hunting."),
      s("Eradicate", "Remove the malware", "Run a full scan, remove persistence (services, tasks, run keys), or reimage if integrity is in doubt."),
      s("Eradicate", "Reset the user's credentials", "Assume credentials used on the device are exposed. Reset and revoke sessions."),
      s("Recover", "Release from isolation", "Once clean and patched, release the device and monitor it for seven days."),
      s("Review", "Find the entry point", "Email, web download, USB or a vulnerability? Close the gap."),
      s("Review", "Record lessons", "Note detection gaps and any control change needed."),
    ],
  },
  {
    slug: "compromised-account",
    name: "Compromised account",
    summary: "Signs that someone other than the owner is using an account.",
    steps: [
      s("Identify", "Review sign-in activity", "Check Entra sign-in logs for unfamiliar locations, devices, legacy protocols and impossible travel."),
      s("Contain", "Lock the attacker out", "Reset the password, revoke all sessions and refresh tokens, and require MFA re-registration."),
      s("Contain", "Disable if privileged", "For admin accounts, disable first and investigate from a separate trusted account."),
      s("Identify", "Find what was accessed", "Review mailbox, SharePoint/OneDrive and Azure activity for the period of compromise."),
      s("Eradicate", "Remove persistence", "Delete rogue inbox rules, forwarding, MFA methods, app passwords, OAuth consents and new accounts."),
      s("Eradicate", "Check how MFA was bypassed", "Token theft, MFA fatigue, legacy auth or no MFA at all? Fix the cause."),
      s("Recover", "Return the account", "Confirm with the user by a trusted channel, then restore access."),
      s("Review", "Assess data exposure", "Decide whether personal data was accessed and whether a regulator or customers must be told."),
      s("Review", "Record lessons", "Note Conditional Access or awareness changes needed."),
    ],
  },
  {
    slug: "ransomware",
    name: "Ransomware",
    summary: "Files are being encrypted or a ransom note has been found.",
    steps: [
      s("Contain", "Isolate affected systems now", "Isolate devices in Defender and disconnect affected servers from the network. Do not power off."),
      s("Contain", "Protect backups", "Confirm backups are offline or immutable and cannot be reached with compromised credentials."),
      s("Identify", "Escalate", "Tell senior management immediately. Engage your cyber insurer and incident response retainer if you have them."),
      s("Identify", "Scope the attack", "Identify patient zero, the ransomware family, affected systems and whether data was stolen."),
      s("Contain", "Cut off attacker access", "Reset privileged credentials (including krbtgt twice), disable compromised accounts, block command-and-control addresses."),
      s("Eradicate", "Remove the attacker", "Find and remove persistence, remote access tools and rogue accounts before restoring anything."),
      s("Recover", "Restore in priority order", "Rebuild from known-good media and restore data from clean backups, most critical services first."),
      s("Recover", "Monitor closely", "Heightened monitoring for at least 30 days for signs of return."),
      s("Review", "Meet reporting duties", "Assess notification duties (in the UK, the ICO within 72 hours for personal data breaches) and report to Action Fraud / NCSC as appropriate."),
      s("Review", "Hold a post-incident review", "Timeline, root cause, what worked, what did not, and funded actions."),
    ],
  },
  {
    slug: "lost-device",
    name: "Lost or stolen device",
    summary: "A laptop, phone or removable media is missing.",
    steps: [
      s("Identify", "Get the facts", "What device, when and where it was lost, was it locked, and what data was on it?"),
      s("Contain", "Lock or wipe the device", "Use Intune to issue a remote lock or wipe. Mark it as lost."),
      s("Contain", "Revoke access", "Revoke the user's sessions, reset their password and remove the device from Entra."),
      s("Identify", "Confirm encryption", "Check BitLocker or device encryption was on and the recovery key is escrowed."),
      s("Recover", "Replace the device", "Issue a replacement and restore the user's access."),
      s("Review", "Assess data exposure", "If unencrypted or unlocked, treat as a potential data breach and assess notification duties."),
      s("Review", "Report the theft", "For theft, obtain a police crime reference for insurance."),
    ],
  },
  {
    slug: "data-leak",
    name: "Data leak",
    summary: "Information was sent, shared or exposed to people who should not have it.",
    steps: [
      s("Identify", "Establish what was exposed", "Which data, how many people it concerns, how sensitive, and who received or could reach it."),
      s("Contain", "Stop the exposure", "Recall the email, remove the sharing link, take down the file or fix the permission."),
      s("Contain", "Ask recipients to delete", "Contact unintended recipients and ask for written confirmation of deletion."),
      s("Identify", "Check for wider access", "Review access logs to see whether anyone else opened or downloaded the data."),
      s("Review", "Assess breach notification", "With your data protection lead, decide whether the regulator and the individuals must be told, and by when."),
      s("Review", "Fix the cause", "Mis-addressed email, over-shared site or missing DLP rule? Put the control in place."),
      s("Review", "Record lessons", "Log the decision and reasoning even if you conclude no notification is needed."),
    ],
  },
];

// ── Recurring security tasks ───────────────────────────────────────────

export type TaskSeed = {
  slug: string;
  title: string;
  cadence: Cadence;
  category: string;
  description: string;
  link?: string;
};

const t = (
  slug: string, cadence: Cadence, category: string, title: string, description: string, link?: string,
): TaskSeed => ({ slug, cadence, category, title, description, link });

export const TASK_SEEDS: TaskSeed[] = [
  t("d-alerts", "daily", "Detect", "Triage new alerts", "Work the alert queue until nothing is left in New.", "/alerts"),
  t("d-incidents", "daily", "Respond", "Check open incidents", "Update the timeline on every open incident and chase outstanding actions.", "/incidents"),
  t("d-backups", "daily", "Resilience", "Confirm last night's backups", "Check the backup console for failed or missed jobs and re-run them."),
  t("d-phish", "daily", "Detect", "Review reported phishing", "Check user-reported messages in Defender and action any that are malicious."),

  t("w-vulns", "weekly", "Vulnerabilities", "Review new critical and high vulnerabilities", "Raise remediation items for anything new, starting with KEV-listed issues.", "/vulnerabilities?severity=4"),
  t("w-sla", "weekly", "Vulnerabilities", "Chase SLA breaches", "Follow up every remediation that is past its due date, or record an exception.", "/vulnerabilities?sla=breached"),
  t("w-identity", "weekly", "Identity", "Review risky users and sign-ins", "Investigate and remediate or dismiss each risky user.", "/identity"),
  t("w-coverage", "weekly", "Assets", "Check agent and scan coverage", "Investigate devices missing from the vulnerability scanner or Defender, and unknown devices on the network.", "/assets?view=gaps"),
  t("w-network", "weekly", "Network", "Review network changes", "Check Auvik for new devices and configuration changes outside change control."),

  t("m-privileged", "monthly", "Identity", "Review privileged role holders", "Confirm every admin role assignment is still needed. Remove what is not.", "/identity?view=roles"),
  t("m-mfa", "monthly", "Identity", "Close MFA registration gaps", "Chase users without MFA registered and confirm new starters are covered.", "/identity?view=mfa"),
  t("m-patch", "monthly", "Vulnerabilities", "Patch compliance check", "After patch week, confirm monthly updates have reached servers and workstations."),
  t("m-exceptions", "monthly", "Vulnerabilities", "Review exceptions due to expire", "Renew with fresh approval or remediate before each exception lapses.", "/vulnerabilities/exceptions"),
  t("m-firewall", "monthly", "Network", "Review firewall rule changes", "Check that every rule change in the month had an approved reason."),
  t("m-score", "monthly", "Posture", "Review Secure Score actions", "Pick the next improvement actions for Microsoft 365 and Azure and schedule them."),
  t("m-restore", "monthly", "Resilience", "Test a file restore", "Restore a sample of files from backup and confirm they open."),
  t("m-jml", "monthly", "Identity", "Reconcile joiners and leavers", "Compare the HR leaver list with enabled accounts and licences."),
  t("m-report", "monthly", "Governance", "Issue the monthly security report", "Review the generated report, add commentary and send it to management.", "/reports"),

  t("q-access", "quarterly", "Identity", "Access review of key systems", "Ask system owners to confirm who has access to finance, HR and other sensitive systems."),
  t("q-risks", "quarterly", "Governance", "Review the risk register", "Re-score each risk, update treatment progress and set the next review date.", "/risks"),
  t("q-phish-sim", "quarterly", "People", "Run a phishing simulation", "Run a simulated campaign and follow up with people who clicked."),
  t("q-tabletop", "quarterly", "Respond", "Incident response tabletop", "Walk one playbook through with IT and management. Record the gaps."),
  t("q-external", "quarterly", "Posture", "Review the external attack surface", "Check public DNS, exposed services and certificates for anything unexpected."),
  t("q-tokens", "quarterly", "Governance", "Check API token and certificate expiry", "Renew this app's connector credentials and any others close to expiry."),
  t("q-restore-db", "quarterly", "Resilience", "Restore drill for this app", "Restore the SecAnalyst database backup to a test location and confirm it opens."),

  t("a-policies", "annual", "Governance", "Review security policies", "Review and re-approve each policy. Record the approval date."),
  t("a-ce", "annual", "Compliance", "Renew Cyber Essentials", "Complete the self-assessment before the certificate lapses.", "/compliance/cyber-essentials"),
  t("a-dr", "annual", "Resilience", "Disaster recovery test", "Recover a critical service end to end and record the time taken."),
  t("a-pentest", "annual", "Posture", "Commission a penetration test", "Scope and schedule an external test. Track findings as remediation items."),
  t("a-suppliers", "annual", "Third party", "Review key supplier security", "Collect current certifications or questionnaires from critical suppliers."),
  t("a-training", "annual", "People", "Security awareness training", "Confirm all staff have completed this year's training."),
];

// ── Starter risks ──────────────────────────────────────────────────────

export type RiskSeed = {
  title: string;
  description: string;
  category: string;
  likelihood: number;
  impact: number;
  residualLikelihood: number;
  residualImpact: number;
  treatment: "mitigate" | "accept" | "transfer" | "avoid";
  treatmentPlan: string;
};

export const RISK_SEEDS: RiskSeed[] = [
  { title: "Ransomware encrypts core systems", description: "An attacker gains access and encrypts file servers and line-of-business systems, halting operations.", category: "Cyber attack", likelihood: 3, impact: 5, residualLikelihood: 2, residualImpact: 4, treatment: "mitigate", treatmentPlan: "EDR on all endpoints, immutable backups, tested restore, admin tiering." },
  { title: "Business email compromise", description: "A mailbox is taken over and used for invoice fraud or to phish customers.", category: "Identity & access", likelihood: 4, impact: 4, residualLikelihood: 2, residualImpact: 4, treatment: "mitigate", treatmentPlan: "MFA for all users, block legacy authentication, payment-change verification procedure." },
  { title: "Unpatched internet-facing system exploited", description: "A known vulnerability in the firewall, VPN or a published service is exploited before it is patched.", category: "Cyber attack", likelihood: 4, impact: 4, residualLikelihood: 3, residualImpact: 4, treatment: "mitigate", treatmentPlan: "KEV-driven patch SLA, weekly external scan, firmware update schedule." },
  { title: "Privileged account compromise", description: "A Global Administrator or domain admin credential is stolen.", category: "Identity & access", likelihood: 2, impact: 5, residualLikelihood: 1, residualImpact: 5, treatment: "mitigate", treatmentPlan: "Separate admin accounts, phishing-resistant MFA, monthly role review, break-glass procedure." },
  { title: "Single point of failure in the security function", description: "One analyst holds all security knowledge and access. Absence leaves alerts unwatched.", category: "People", likelihood: 4, impact: 3, residualLikelihood: 3, residualImpact: 3, treatment: "mitigate", treatmentPlan: "Documented runbooks, named deputy in IT, managed detection cover out of hours." },
  { title: "Supplier or SaaS provider breach", description: "A third party holding our data or with access to our systems is compromised.", category: "Third party", likelihood: 3, impact: 4, residualLikelihood: 3, residualImpact: 3, treatment: "mitigate", treatmentPlan: "Supplier inventory, annual security review of critical suppliers, least-privilege integrations." },
  { title: "Loss of an unencrypted device", description: "A laptop or removable drive holding personal data is lost or stolen.", category: "Data protection", likelihood: 3, impact: 3, residualLikelihood: 3, residualImpact: 1, treatment: "mitigate", treatmentPlan: "BitLocker enforced by policy, remote wipe, removable media restricted." },
  { title: "Backups fail when needed", description: "Backups are incomplete, untested or reachable by an attacker, so recovery fails.", category: "Resilience", likelihood: 2, impact: 5, residualLikelihood: 1, residualImpact: 5, treatment: "mitigate", treatmentPlan: "Daily job checks, monthly restore test, offline or immutable copy." },
  { title: "Unmanaged devices on the network", description: "Personal or unknown devices connect to the corporate network without protection or patching.", category: "Cyber attack", likelihood: 4, impact: 3, residualLikelihood: 3, residualImpact: 2, treatment: "mitigate", treatmentPlan: "Weekly coverage review, guest network separation, network access control." },
];
