"use client";

/**
 * VerifyFirst — Fraud & Scam Detection Web App for South Africans
 * Single-file Next.js (App Router) page. Put this file at app/page.tsx (or src/app/page.tsx).
 *
 * - Scam Checker: runs 100% in the browser (nothing you paste is sent anywhere).
 * - Reports, Warning Board and Tracking are saved in the browser (localStorage) on each device.
 * - No database, no API keys, no paid services needed.
 */

import { useState } from "react";
import type { ChangeEvent } from "react";

// ===== ENGINE START ==========================================================

type Level = "safe" | "caution" | "likely" | "critical";
type Severity = "hard" | "warn" | "minor";
type Category =
  | "Job scam"
  | "Phishing"
  | "Investment or crypto scam"
  | "Prize or lottery scam"
  | "Fake seller or buyer"
  | "SIM swap or OTP theft"
  | "Loan scam"
  | "Recovery scam"
  | "Impersonation"
  | "Money mule"
  | "Advance-fee scam";

type Rule = {
  id: string;
  label: string;
  why: string;
  weight: number;
  sev: Severity;
  cat: Category | null;
  re: RegExp;
  needs?: string[]; // only counts if at least one of these rules already matched
};

type Finding = {
  id: string;
  label: string;
  why: string;
  weight: number;
  sev: Severity;
  cat: Category | null;
  evidence: string;
};

type LinkIssue = { text: string; weight: number; hard: boolean };
type LinkFinding = { raw: string; host: string; official: boolean; issues: LinkIssue[]; note?: string };

type Analysis = {
  score: number;
  level: Level;
  findings: Finding[];
  links: LinkFinding[];
  phones: string[];
  category: Category | null;
  reassure: string[];
};

const RULES: Rule[] = [
  {
    id: "upfront",
    label: "Asks you to pay first",
    why: "Real employers, lenders and prize promoters do not charge a fee before giving you a job, loan or prize. This is the most common South African job and loan scam.",
    weight: 35,
    sev: "hard",
    cat: "Advance-fee scam",
    re: /\b(?:registration|admin(?:istration)?|processing|application|training|uniform|medical|clearance|security|delivery|release|insurance|activation|booking|joining|verification)\s+(?:fee|payment|deposit|charge)s?\b|\b(?:pay|send|deposit|transfer)\s+(?:a\s+|an\s+|the\s+)?(?:small\s+)?(?:fee|deposit|amount)\b|\b(?:pay|send|deposit|transfer)\s+R\s?\d[\d\s,.]*|\b(?:up-?front|advance)\s+(?:payment|fee|deposit)\b/i,
  },
  {
    id: "credentials",
    label: "Asks for your PIN, OTP, password or card details",
    why: "Banks never ask you to send, read out or type in a PIN, OTP, password or CVV in reply to an SMS, WhatsApp, email or phone call.",
    weight: 35,
    sev: "hard",
    cat: "Phishing",
    re: /\b(?:send|share|give|provide|enter|confirm|reply\s+with|forward|tell|read\s+out|submit)\s+(?:us\s+|me\s+|the\s+)?(?:your\s+|ur\s+)?(?:otp|one[\s-]?time\s+(?:pin|password)|pin|password|cvv|card\s+(?:number|details)|id\s+number|banking\s+details|bank\s+details|login\s+details|app\s+code)\b|\bverify\s+your\s+(?:identity|account|details|banking)\b|\b(?:update|confirm)\s+your\s+(?:banking|bank|account|kyc|card)\b/i,
  },
  {
    id: "lock",
    label: "Threatens to block or close your account",
    why: "Scammers frighten you with a locked, suspended or expiring account so you click before you think.",
    weight: 20,
    sev: "warn",
    cat: "Phishing",
    re: /\b(?:account|card|profile|sim|number|app|wallet)\b[^.!?\n]{0,25}\b(?:blocked|locked|suspended|frozen|closed|deactivated|restricted|limited|expire[sd]?)\b|\bpermanent(?:ly)?\s+(?:suspen\w*|clos\w*|block\w*)|\bunusual\s+activity\b|\bsuspicious\s+(?:activity|login|transaction)\b/i,
  },
  {
    id: "urgency",
    label: "Pressure to act quickly",
    why: "Genuine organisations give you time. Scammers rush you so you do not check.",
    weight: 12,
    sev: "warn",
    cat: null,
    re: /\b(?:urgent(?:ly)?|immediately|within\s+\d+\s+(?:hours?|hrs?|minutes?|mins?)|act\s+now|last\s+chance|expires?\s+(?:today|soon|tonight)|hurry|asap|don(?:'|’)t\s+delay|final\s+(?:notice|warning)|limited\s+(?:slots|spots|time)|spots\s+are\s+limited)\b/i,
  },
  {
    id: "secrecy",
    label: "Asks you to keep it secret",
    why: "Scammers isolate you so nobody can warn you.",
    weight: 18,
    sev: "warn",
    cat: null,
    re: /\b(?:keep\s+(?:this|it)\s+(?:a\s+)?(?:secret|confidential|between\s+us)|don(?:'|’)t\s+tell\s+(?:anyone|anybody|your)|do\s+not\s+tell\s+(?:anyone|anybody|your)|tell\s+no\s+one)\b/i,
  },
  {
    id: "guarantee",
    label: "Guaranteed or risk-free returns",
    why: "No legitimate investment can guarantee profit. The FSCA lists unrealistic returns as a top red flag.",
    weight: 30,
    sev: "hard",
    cat: "Investment or crypto scam",
    re: /\b(?:guarantee[d]?\s+(?:returns?|profits?|income|payouts?)|risk[\s-]?free|100\s?%\s+(?:safe|guaranteed|profit)|no\s+risk)\b/i,
  },
  {
    id: "highreturn",
    label: "Promises huge, fast returns",
    why: "Double-your-money and daily or weekly percentage returns are typical of pyramid schemes and fake trading platforms.",
    weight: 22,
    sev: "warn",
    cat: "Investment or crypto scam",
    re: /\b\d{2,4}\s?%\s*(?:daily|weekly|monthly|per\s+(?:day|week|month)|returns?|profit|interest|roi)\b|\b(?:double|triple|multiply)\s+your\s+(?:money|investment|funds)\b|\bpassive\s+income\b|\bfinancial\s+freedom\b/i,
  },
  {
    id: "crypto",
    label: "Crypto, forex or trading-signal pitch",
    why: "Crypto and forex are the fastest-growing areas of investment fraud, and crypto is not regulated by the FSCA. Check the FSCA warning list before you pay anything.",
    weight: 10,
    sev: "minor",
    cat: "Investment or crypto scam",
    re: /\b(?:crypto(?:currency)?|bitcoin|forex|trading\s+(?:signals?|bot|platform|account|group)|usdt|binary\s+options?|mining\s+(?:pool|app)|stokvel\s+investment|pyramid|ponzi|investment\s+(?:opportunity|club|group))\b/i,
  },
  {
    id: "prize",
    label: "Says you won something or were selected",
    why: "You cannot win a competition you did not enter. Prize and inheritance messages are bait to get your details or a fee.",
    weight: 28,
    sev: "warn",
    cat: "Prize or lottery scam",
    re: /\b(?:congratulations|you(?:'|’)?ve\s+won|you\s+(?:have\s+)?(?:won|been\s+selected)|lucky\s+winner|lottery|jackpot|claim\s+your\s+(?:prize|reward|gift)|free\s+(?:iphone|laptop|gift|data|airtime)|inheritance|unclaimed)\b/i,
  },
  {
    id: "job",
    label: "Too-good-to-be-true job offer",
    why: "High pay for easy work with no experience, no interview or simple like-and-share tasks is how fake job adverts hook people.",
    weight: 15,
    sev: "warn",
    cat: "Job scam",
    re: /\b(?:no\s+(?:experience|qualifications?|cv|interview|matric)(?:\s+(?:needed|required))?|work\s+from\s+home|hiring\s+(?:now|immediately|urgently)|easy\s+money|part[\s-]?time\s+(?:job|work)|(?:like|share|subscribe|rate|review)\s+(?:and\s+)?(?:\w+\s+){0,2}(?:videos?|products?|posts?|hotels?|apps?|reels|tiktok)|task[\s-]?based|earn\s+R?\s?\d[\d\s,.]*\s*(?:per|a|\/|every)\s*(?:day|week|hour)|R\s?\d[\d\s,.]*\s*(?:per|a|\/)\s*day)/i,
  },
  {
    id: "mule",
    label: "Wants to use your bank account",
    why: "Receiving or moving other people’s money is money-mule fraud. It is illegal and you can be held responsible.",
    weight: 30,
    sev: "hard",
    cat: "Money mule",
    re: /\b(?:(?:receive|deposit)\s+(?:money|funds|payments?)\s+(?:in|into)\s+your\s+(?:bank\s+)?account|use\s+your\s+(?:bank\s+)?account|allow\s+(?:us|me)\s+to\s+use\s+your\s+account|keep\s+\d{1,2}\s?%\s+(?:of|commission)|your\s+account\s+to\s+receive)\b/i,
  },
  {
    id: "untrace",
    label: "Wants payment by an untraceable method",
    why: "Vouchers, cash-send, e-wallets, airtime, crypto and Western Union are hard or impossible to reverse, which is why scammers ask for them.",
    weight: 22,
    sev: "warn",
    cat: "Advance-fee scam",
    re: /\b(?:gift\s?cards?|vouchers?|e-?wallet|cash\s?send|instant\s+money|western\s+union|moneygram|airtime|1voucher|ott\s+voucher|bitcoin|usdt)\b/i,
  },
  {
    id: "recovery",
    label: "Offers to recover lost money for a fee",
    why: "Recovery scams target people who were already scammed. Nobody can guarantee to get your money back, and real help never costs an upfront fee.",
    weight: 25,
    sev: "warn",
    cat: "Recovery scam",
    re: /\b(?:(?:recover|retrieve|get\s+back)\s+(?:your\s+)?(?:lost\s+|stolen\s+)?(?:money|funds|crypto)|funds?\s+recovery|recovery\s+(?:fee|agent|service))\b/i,
  },
  {
    id: "emergency",
    label: "Pretends to be someone you know or in trouble",
    why: "‘Hi Mom, new number’ and stranded-abroad messages use emotion to get fast money. Call the person on their old number.",
    weight: 20,
    sev: "warn",
    cat: "Impersonation",
    re: /\b(?:hi\s+(?:mom|mum|dad|mama)|new\s+(?:number|phone)|my\s+phone\s+(?:is\s+)?(?:broke\w*|damaged|lost)|i\s+am\s+(?:stranded|in\s+trouble)|i(?:'|’)m\s+(?:stranded|in\s+trouble)|oil\s+rig|deployed\s+(?:overseas|soldier)|send\s+(?:me\s+)?money\s+(?:urgent\w*|quick\w*|now))\b/i,
  },
  {
    id: "seller",
    label: "Fake buyer or seller tricks",
    why: "Reserve-deposits, screenshots of ‘proof of payment’, overpayment refunds and ‘courier will collect’ are classic online marketplace scams.",
    weight: 22,
    sev: "warn",
    cat: "Fake seller or buyer",
    re: /\b(?:deposit\s+(?:first\s+)?to\s+(?:hold|reserve|secure)|reserve\s+(?:it|the\s+item|your)|(?:pop|proof\s+of\s+payment)\s+(?:attached|sent|below)|paid\s+(?:you\s+)?(?:too\s+much|by\s+mistake)|overpa(?:id|yment)|refund\s+(?:me\s+)?the\s+(?:balance|difference|extra)|courier\s+will\s+(?:collect|pick)|pay\s+(?:first|before\s+(?:delivery|viewing|collection)))\b/i,
  },
  {
    id: "sim",
    label: "SIM swap or RICA scare",
    why: "Fake RICA updates and SIM upgrades are used to take over your number and intercept your bank OTPs.",
    weight: 28,
    sev: "warn",
    cat: "SIM swap or OTP theft",
    re: /\b(?:sim\s+swap|sim\s+upgrade|rica\s+(?:update|expir\w*|verification|deadline)|(?:sim|number)\s+(?:will\s+be\s+)?(?:deactivated|disconnected|blocked)|port(?:ing)?\s+your\s+number)\b/i,
  },
  {
    id: "remote",
    label: "Asks you to install an app or allow remote access",
    why: "Remote-access apps let a criminal see your screen and empty your bank account.",
    weight: 30,
    sev: "hard",
    cat: "Phishing",
    re: /\b(?:anydesk|teamviewer|quick\s?support|remote\s+access|download\s+(?:the\s+)?(?:apk|app)\s+(?:from|using|via)|install\s+(?:this|the)\s+app)\b/i,
  },
  {
    id: "loan",
    label: "Loan that is ‘guaranteed’ or needs no checks",
    why: "Loan scams promise approval for everyone, then ask for an ‘insurance’ or ‘admin’ fee first.",
    weight: 22,
    sev: "warn",
    cat: "Loan scam",
    re: /\b(?:loan\s+(?:approved|guaranteed|offer)|guaranteed\s+loan|blacklisted\s+(?:ok|welcome|accepted)|no\s+credit\s+check|no\s+collateral|instant\s+(?:loan|cash))\b/i,
  },
  {
    id: "govname",
    label: "Uses a government or delivery name",
    why: "SARS refunds, SASSA grants, Post Office and customs fees, and traffic fines are often faked. Check on the official website, not through the link.",
    weight: 10,
    sev: "minor",
    cat: "Impersonation",
    re: /\b(?:sars|e-?filing|tax\s+refund|sassa|srd\s+grant|r350\s+grant|home\s+affairs|post\s?office|customs|traffic\s+fine|aarto|natis|uif|unemployment\s+fund)\b/i,
  },
  {
    id: "greeting",
    label: "Generic greeting",
    why: "Messages that start ‘Dear customer’ are mass-sent. Your real bank uses your name.",
    weight: 8,
    sev: "minor",
    cat: null,
    re: /\bdear\s+(?:customer|client|sir|madam|beneficiary|winner|user|applicant|account\s+holder|valued)\b/i,
  },
  {
    id: "clicklink",
    label: "Tells you to tap a link",
    why: "Do not tap links in unexpected messages. Open the app or type the website yourself.",
    weight: 8,
    sev: "minor",
    cat: null,
    re: /\b(?:click|tap|open|follow|visit)\s+(?:on\s+)?(?:the\s+|this\s+)?(?:link|url|here)\b/i,
  },
  // ---- rules below depend on earlier ones ----
  {
    id: "chatapp",
    label: "Recruiting through WhatsApp or Telegram",
    why: "Fake recruiters like chat apps because they leave no company trail. Genuine employers use official emails and websites.",
    weight: 10,
    sev: "minor",
    cat: "Job scam",
    needs: ["job", "upfront"],
    re: /\b(?:whatsapp|telegram|wa\.me|t\.me)\b/i,
  },
  {
    id: "freemail",
    label: "‘Official’ offer from a free email address",
    why: "Real companies and banks email from their own domain, not Gmail, Yahoo or Hotmail.",
    weight: 10,
    sev: "minor",
    cat: null,
    needs: ["job", "upfront", "credentials", "lock", "loan", "guarantee"],
    re: /[a-z0-9._%+-]+@(?:gmail|yahoo|hotmail|outlook|webmail|mail)\.(?:com|co\.za)/i,
  },
  {
    id: "iddocs",
    label: "Asks for ID copies or bank statements early",
    why: "Sending your ID and bank documents to an unverified ‘recruiter’ or ‘lender’ sets you up for identity theft.",
    weight: 8,
    sev: "minor",
    cat: null,
    needs: ["job", "loan", "upfront"],
    re: /\b(?:copy\s+of\s+(?:your\s+)?id|id\s+copy|(?:send|submit)\s+(?:your\s+)?(?:id|passport|selfie|proof\s+of\s+residence|bank\s+statement|matric\s+certificate))\b/i,
  },
  {
    id: "bankname",
    label: "Uses a bank’s name with pressure or a link",
    why: "Bank-name messages that pressure you or include a link are the most common phishing pattern in South Africa.",
    weight: 8,
    sev: "minor",
    cat: "Phishing",
    needs: ["lock", "credentials", "clicklink", "urgency"],
    re: /\b(?:fnb|absa|capitec|nedbank|standard\s+bank|discovery\s+bank|tymebank|african\s+bank|investec)\b/i,
  },
];

type Brand = { name: string; keys: string[]; domains: string[] };
const BRANDS: Brand[] = [
  { name: "FNB", keys: ["fnb"], domains: ["fnb.co.za"] },
  { name: "ABSA", keys: ["absa"], domains: ["absa.co.za", "absa.africa"] },
  { name: "Capitec", keys: ["capitec"], domains: ["capitecbank.co.za"] },
  { name: "Standard Bank", keys: ["standardbank"], domains: ["standardbank.co.za", "standardbank.com"] },
  { name: "Nedbank", keys: ["nedbank"], domains: ["nedbank.co.za"] },
  { name: "Discovery", keys: ["discovery"], domains: ["discovery.co.za"] },
  { name: "TymeBank", keys: ["tymebank"], domains: ["tymebank.co.za"] },
  { name: "African Bank", keys: ["africanbank"], domains: ["africanbank.co.za"] },
  { name: "SARS", keys: ["sars", "efiling"], domains: ["sars.gov.za"] },
  { name: "SA Post Office", keys: ["postoffice"], domains: ["postoffice.co.za"] },
  { name: "SASSA", keys: ["sassa"], domains: ["sassa.gov.za"] },
  { name: "Home Affairs", keys: ["homeaffairs"], domains: ["dha.gov.za"] },
  { name: "Vodacom", keys: ["vodacom"], domains: ["vodacom.co.za"] },
  { name: "MTN", keys: ["mtn"], domains: ["mtn.co.za", "mtn.com"] },
  { name: "Telkom", keys: ["telkom"], domains: ["telkom.co.za"] },
  { name: "Cell C", keys: ["cellc"], domains: ["cellc.co.za"] },
  { name: "Takealot", keys: ["takealot"], domains: ["takealot.com"] },
  { name: "Old Mutual", keys: ["oldmutual"], domains: ["oldmutual.co.za"] },
  { name: "Sanlam", keys: ["sanlam"], domains: ["sanlam.co.za"] },
];

const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly"];
const SUSPECT_TLDS = ["xyz", "top", "click", "icu", "buzz", "cfd", "sbs", "rest", "monster", "cyou", "quest", "vip", "work", "support", "help", "loan", "win", "bid", "gq", "tk", "ml", "ga", "cf", "zip"];
const SUFFIX = /^(?:bank|banking|login|logon|secure|security|verify|verification|online|update|refund|refunds|support|pay|payment|portal|help|alert|kyc|sa|za|app|care|service|services|\d+)$/;

function tokenHasBrand(token: string, key: string): boolean {
  if (key.length > 4) return token.includes(key);
  return token === key || (token.startsWith(key) && SUFFIX.test(token.slice(key.length)));
}

function isOfficial(host: string): boolean {
  if (host.endsWith(".gov.za")) return true;
  return BRANDS.some((b) => b.domains.some((d) => host === d || host.endsWith("." + d)));
}

function clip(s: string): string {
  const t = s.replace(/\s+/g, " ").trim();
  return t.length > 70 ? t.slice(0, 67) + "…" : t;
}

function extractLinks(text: string): string[] {
  const noEmails = text.replace(/[^\s@]+@[^\s@]+\.[^\s@]+/g, " ");
  const re = /\b(?:https?:\/\/|www\.)[^\s<>"'`]+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|biz|xyz|top|click|online|site|icu|shop|live|link|ly|cc|vip|club|work|help|support|co\.za|org\.za|gov\.za|net\.za|africa|app|page|cfd|sbs|buzz|win|loan|tk|ml|ga|cf|gq|zip)\b(?:\/[^\s<>"'`]*)?/gi;
  const found = noEmails.match(re) || [];
  const clean = found.map((l) => l.replace(/[.,;:!?)\]]+$/, ""));
  return Array.from(new Set(clean)).slice(0, 8);
}

function extractPhones(text: string): string[] {
  const found = text.match(/(?:\+27|\b0)[\s-]?\d{2}[\s-]?\d{3}[\s-]?\d{4}\b/g) || [];
  return Array.from(new Set(found.map((p) => p.trim()))).slice(0, 4);
}

function analyseLink(raw: string): LinkFinding {
  let host = raw.toLowerCase();
  let username = "";
  try {
    const u = new URL(/^https?:\/\//i.test(raw) ? raw : "http://" + raw);
    host = u.hostname.toLowerCase().replace(/^www\./, "");
    username = u.username;
  } catch {
    host = raw.toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/^www\./, "");
  }
  const official = isOfficial(host);
  const issues: LinkIssue[] = [];
  if (official) {
    return { raw, host, official, issues, note: "This matches a known official website. Even so, open the app or type the address yourself instead of tapping links." };
  }
  const tokens = host.split(/[.-]/);
  for (const b of BRANDS) {
    if (b.keys.some((k) => tokens.some((t) => tokenHasBrand(t, k)))) {
      issues.push({ text: `Uses the name ${b.name} but is not one of its known websites (${b.domains[0]}).`, weight: 40, hard: true });
      break;
    }
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) issues.push({ text: "Uses a number address instead of a real website name.", weight: 25, hard: true });
  if (username) issues.push({ text: "Contains an @ trick that hides the real website.", weight: 25, hard: true });
  if (host.includes("xn--")) issues.push({ text: "Uses look-alike international characters (punycode).", weight: 22, hard: true });
  if (SHORTENERS.includes(host)) issues.push({ text: "Shortened link that hides where it really goes.", weight: 18, hard: false });
  const tld = host.split(".").pop() || "";
  if (SUSPECT_TLDS.includes(tld)) issues.push({ text: `Ends in .${tld}, an extension often used for throw-away scam sites.`, weight: 14, hard: false });
  if (/(?:verify|secure|login|logon|update|refund|claim|kyc|otp|alert|unlock|reactivate|giveaway|bonus|winner)/.test(host)) {
    issues.push({ text: "The address contains words like verify, secure, login or refund.", weight: 12, hard: false });
  }
  if ((host.match(/-/g) || []).length >= 3 || host.split(".").length >= 5) issues.push({ text: "Unusually long address with many hyphens or sub-domains.", weight: 10, hard: false });
  if (/^http:\/\//i.test(raw)) issues.push({ text: "Not using a secure (https) connection.", weight: 6, hard: false });
  return { raw, host, official, issues };
}

function levelFor(score: number): Level {
  if (score >= 60) return "critical";
  if (score >= 35) return "likely";
  if (score >= 15) return "caution";
  return "safe";
}

function analyse(input: string): Analysis {
  const text = input.trim();
  const findings: Finding[] = [];
  const hit = new Set<string>();

  for (const r of RULES) {
    if (r.needs && !r.needs.some((n) => hit.has(n))) continue;
    const m = text.match(r.re);
    if (m) {
      hit.add(r.id);
      findings.push({ id: r.id, label: r.label, why: r.why, weight: r.weight, sev: r.sev, cat: r.cat, evidence: clip(m[0]) });
    }
  }

  const letters = text.replace(/[^A-Za-z]/g, "");
  if (letters.length >= 40 && letters.replace(/[^A-Z]/g, "").length / letters.length > 0.5) {
    findings.push({ id: "caps", label: "Shouting in capital letters", why: "Official messages are rarely written in ALL CAPS.", weight: 6, sev: "minor", cat: null, evidence: "" });
  }
  if ((text.match(/!/g) || []).length >= 3) {
    findings.push({ id: "excl", label: "Lots of exclamation marks", why: "Hype and excitement are used to rush you.", weight: 5, sev: "minor", cat: null, evidence: "" });
  }

  const links = extractLinks(text).map(analyseLink);
  const phones = extractPhones(text);

  let total = findings.reduce((s, f) => s + f.weight, 0);
  let hasHard = findings.some((f) => f.sev === "hard");
  for (const l of links) {
    total += Math.min(45, l.issues.reduce((s, i) => s + i.weight, 0));
    if (l.issues.some((i) => i.hard)) hasHard = true;
  }

  const reassure: string[] = [];
  if (/\b(?:never|do\s+not|don(?:'|’)t)\s+share\s+(?:this\s+|your\s+)?(?:otp|pin|code|password)/i.test(text)) {
    reassure.push("The message tells you not to share your code. Genuine banks do say this.");
    if (!hasHard) total = Math.max(0, total - 8);
  }
  if (links.some((l) => l.official)) reassure.push("A link matches an official website address.");

  let score = Math.min(100, Math.round(total));
  if (hasHard && score < 55) score = 55;

  const tally = new Map<Category, number>();
  for (const f of findings) if (f.cat) tally.set(f.cat, (tally.get(f.cat) || 0) + f.weight);
  for (const l of links) if (l.issues.some((i) => i.hard)) tally.set("Phishing", (tally.get("Phishing") || 0) + 40);
  let category: Category | null = null;
  let best = 0;
  tally.forEach((v, k) => {
    if (v > best) {
      best = v;
      category = k;
    }
  });
  if (category === "Advance-fee scam" && hit.has("job")) category = "Job scam";
  if (score < 15) category = null;

  return { score, level: levelFor(score), findings, links, phones, category, reassure };
}

// ===== ENGINE END ============================================================

const LEVEL_UI: Record<Level, { title: string; sub: string }> = {
  safe: { title: "No known scam patterns found", sub: "Nothing suspicious matched. That does not prove it is safe, so still verify through official channels." },
  caution: { title: "Some warning signs", sub: "Be careful. Check who is really behind this before you reply, click or pay." },
  likely: { title: "Likely a scam", sub: "Several warning signs match known South African scams. Do not pay or share any details." },
  critical: { title: "Very likely a scam", sub: "This matches major red flags. Do not reply, click, pay or share anything." },
};

const ADVICE: Record<Category, string[]> = {
  "Job scam": [
    "Never pay to get a job. Real employers do not charge registration, training, uniform or admin fees.",
    "Search the company name with the word scam, and check it is registered on the CIPC website (cipc.co.za).",
    "Apply only through the company’s own website or a well-known job portal, not WhatsApp or Telegram chats.",
    "Do not send your ID or bank details until you have confirmed the employer is real.",
    "Job scams can be reported to the Department of Employment and Labour.",
  ],
  Phishing: [
    "Do not click the link or reply. Open your banking app or type the bank’s website yourself.",
    "Banks never ask for your PIN, OTP, password or CVV.",
    "Call the number on the back of your card if you are unsure.",
    "If you already shared details, call your bank straight away and ask them to block access.",
  ],
  "Investment or crypto scam": [
    "Check the company on fsca.co.za. Offering financial products in South Africa needs FSCA authorisation.",
    "No one can guarantee returns. Walk away from anything that promises fast, risk-free profit.",
    "Report suspected schemes to the FSCA Ethics and Fraud Hotline: 0800 313 626.",
  ],
  "Prize or lottery scam": [
    "You cannot win something you did not enter. Never pay a fee to claim a prize.",
    "Do not share your ID, bank or card details with the sender.",
  ],
  "Fake seller or buyer": [
    "Only hand over goods after the money is in your account. A screenshot of a payment proves nothing.",
    "Do not pay deposits to hold an item. Meet in a safe public place and use the platform’s own payment protection.",
  ],
  "SIM swap or OTP theft": [
    "Call your mobile provider on its official number. RICA updates are not done through links.",
    "If your phone suddenly loses signal, contact your bank immediately.",
    "Never share an OTP with anyone.",
  ],
  "Loan scam": [
    "Genuine lenders do not ask for an upfront fee before paying out. Check that the lender is registered with the National Credit Regulator (ncr.org.za).",
    "Do not send your ID or bank statements to unknown lenders.",
  ],
  "Recovery scam": [
    "Nobody can guarantee to get your money back. Do not pay any recovery fee.",
    "Report the original scam to SAPS and your bank. Only they can start a real investigation.",
  ],
  Impersonation: [
    "Contact the real organisation or person using a number or website you already trust.",
    "Agree a family code word so you can confirm emergencies.",
    "Do not send money to a new number or account without checking.",
  ],
  "Money mule": [
    "Do not let anyone use your bank account to receive or move money. It is illegal and you can be held responsible.",
    "Stop all contact and tell your bank if you have already done it.",
  ],
  "Advance-fee scam": [
    "Stop paying. A real offer never needs money from you first.",
    "Do not pay by voucher, cash-send, e-wallet or crypto to someone you have not met.",
  ],
};

const GENERIC_ADVICE = [
  "Do not reply, click or pay until you have checked with the real organisation using contact details you find yourself.",
  "Ask someone you trust to look at the message before you act.",
  "Search the company or phone number online together with the word scam.",
];

const REPORT_TYPES = [
  "Job offer scam",
  "Phishing (bank, SARS, courier, etc.)",
  "Fake investment, crypto or forex",
  "Fake online seller or buyer",
  "Prize or lottery scam",
  "SIM swap or OTP theft",
  "Loan scam",
  "Romance or emergency-money scam",
  "Recovery scam",
  "Other",
];

const CATEGORY_TO_TYPE: Record<Category, string> = {
  "Job scam": REPORT_TYPES[0],
  Phishing: REPORT_TYPES[1],
  "Investment or crypto scam": REPORT_TYPES[2],
  "Fake seller or buyer": REPORT_TYPES[3],
  "Prize or lottery scam": REPORT_TYPES[4],
  "SIM swap or OTP theft": REPORT_TYPES[5],
  "Loan scam": REPORT_TYPES[6],
  Impersonation: REPORT_TYPES[7],
  "Recovery scam": REPORT_TYPES[8],
  "Money mule": REPORT_TYPES[9],
  "Advance-fee scam": REPORT_TYPES[9],
};

const CHANNELS = ["SMS", "WhatsApp", "Email", "Phone call", "Social media", "Website or app", "In person", "Other"];

const SAMPLES: { label: string; text: string }[] = [
  {
    label: "Job scam",
    text: "CONGRATULATIONS! You have been selected for a Work From Home job, earn R3500 per day. No experience needed. Pay a once-off registration fee of R350 via CashSend to secure your position. Reply on WhatsApp 072 123 4567 urgently, spots are limited!",
  },
  {
    label: "Phishing",
    text: "FNB Alert: Your account has been locked due to unusual activity. Verify your identity now to prevent permanent suspension: http://fnb-secure-verify.xyz/login",
  },
  {
    label: "Investment",
    text: "Join our crypto forex trading group! Guaranteed returns of 40% weekly, risk-free. Deposit R1000 today and double your money. Limited slots, DM now.",
  },
  {
    label: "Safe example",
    text: "Hi Thabo, your Takealot order has been dispatched and should arrive on Tuesday. You can track it in the Takealot app. Thanks for shopping with us.",
  },
];

// ---------- Reports (saved on this device) ----------

type Status = "pending" | "verified" | "inconclusive";
type Report = {
  ref: string;
  type: string;
  title: string;
  description: string;
  channel: string;
  identifier: string;
  amount: string;
  date: string;
  evidence: string;
  screenshot: string;
  status: Status;
  created: string;
  note: string;
};
type Draft = {
  type: string;
  title: string;
  description: string;
  channel: string;
  identifier: string;
  amount: string;
  date: string;
  evidence: string;
  screenshot: string;
  agree: boolean;
};

const EMPTY_DRAFT: Draft = {
  type: REPORT_TYPES[0],
  title: "",
  description: "",
  channel: CHANNELS[0],
  identifier: "",
  amount: "",
  date: "",
  evidence: "",
  screenshot: "",
  agree: false,
};

const STORE_KEY = "verifyfirst.reports.v1";
// Change this PIN before you share the site. It only unlocks reviewer mode on the device it is used on.
const REVIEWER_PIN = "verify2026";

function loadReports(): Report[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(STORE_KEY);
    return raw ? (JSON.parse(raw) as Report[]) : [];
  } catch {
    return [];
  }
}

function saveReports(list: Report[]): boolean {
  try {
    window.localStorage.setItem(STORE_KEY, JSON.stringify(list));
    return true;
  } catch {
    return false;
  }
}

function redact(s: string): string {
  return s
    .replace(/\b(?:\d[ -]?){15}\d\b/g, "[card number removed]")
    .replace(/\b\d{6}[ -]?\d{4}[ -]?\d{3}\b/g, "[ID number removed]")
    .replace(/\b(otp|pin|cvv|password)\s*(?:is|:|=)\s*\S+/gi, "$1: [removed]");
}

function makeRef(): string {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let out = "VF-";
  for (let i = 0; i < 6; i++) out += chars[Math.floor(Math.random() * chars.length)];
  return out;
}

function shrinkImage(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("read"));
    reader.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error("img"));
      img.onload = () => {
        const max = 900;
        const scale = Math.min(1, max / Math.max(img.width, img.height));
        const canvas = document.createElement("canvas");
        canvas.width = Math.round(img.width * scale);
        canvas.height = Math.round(img.height * scale);
        const ctx = canvas.getContext("2d");
        if (!ctx) return reject(new Error("ctx"));
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        resolve(canvas.toDataURL("image/jpeg", 0.6));
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  });
}

// ---------- Public warnings (from published sources) ----------

type BoardItem = {
  id: string;
  type: string;
  title: string;
  summary: string;
  date?: string;
  source?: { label: string; url: string };
  local?: boolean;
};

const PUBLIC_WARNINGS: BoardItem[] = [
  {
    id: "p1",
    type: REPORT_TYPES[2],
    title: "Equity Edge",
    summary: "The FSCA issued a public warning about unlicensed investment offers from Equity Edge. Forex and online platforms are among the fastest-growing fraud areas.",
    date: "March 2026",
    source: { label: "IOL", url: "https://iol.co.za/personal-finance/financial-planning/2026-03-05-fsca-warns-south-africans-about-equity-edge/" },
  },
  {
    id: "p2",
    type: REPORT_TYPES[2],
    title: "Cloud 9 Investments SA",
    summary: "South Africans were warned to be extremely careful with this investment firm. The FSCA also warned about unsolicited investment offers on social media.",
    date: "May 2026",
    source: { label: "BusinessTech", url: "https://businesstech.co.za/news/?p=860988" },
  },
  {
    id: "p3",
    type: REPORT_TYPES[2],
    title: "Fast Track Global Trade",
    summary: "A website claiming to offer lucrative investments. The FSCA confirmed it is not authorised to provide financial services in South Africa and got no reply from the operators.",
    source: { label: "Moonstone", url: "https://www.moonstone.co.za/?p=58056" },
  },
  {
    id: "p4",
    type: REPORT_TYPES[2],
    title: "TradeFD claiming a fake FSP number",
    summary: "The FSCA confirmed TradeFD is not authorised and that the FSP number it displayed does not belong to it. Always verify an FSP number on the FSCA website.",
    source: { label: "Moonstone", url: "https://www.moonstone.co.za/?p=56841" },
  },
  {
    id: "p5",
    type: REPORT_TYPES[2],
    title: "Quantum Wins",
    summary: "The FSCA said this entity is not authorised to offer financial services in South Africa, and attempts to contact it failed.",
    date: "November 2025",
    source: { label: "IOL", url: "https://iol.co.za/personal-finance/financial-planning/2025-11-12-fsca-issues-multiple-warnings-over-fraudulent-investment-schemes/" },
  },
  {
    id: "p6",
    type: REPORT_TYPES[2],
    title: "Deepfake adverts using famous South Africans",
    summary: "AI-made videos of well-known business figures have been used to promote fake investments. The FSCA warned about this. A famous face in an advert is not proof of anything.",
    source: { label: "Moonstone (FSCA warnings)", url: "https://www.moonstone.co.za/tag/fscawarning/" },
  },
  {
    id: "p7",
    type: REPORT_TYPES[0],
    title: "‘Pay to get hired’ job adverts",
    summary: "Fake adverts promise high pay with no experience, then ask for registration, training or uniform fees. Legitimate employers do not charge you to work for them.",
    source: { label: "Capitec Fraud Centre", url: "https://www.capitecbank.co.za/fraud-centre/stay-safe-from-job-scams/" },
  },
  {
    id: "p8",
    type: REPORT_TYPES[0],
    title: "Jobs that only involve ‘receiving money’",
    summary: "Some job adverts offer quick cash for letting money pass through your bank account. It is not a real job, and you could be held responsible for the fraud.",
    source: { label: "Capitec Fraud Centre", url: "https://www.capitecbank.co.za/fraud-centre/avoid-these-common-scams/" },
  },
  {
    id: "p9",
    type: REPORT_TYPES[8],
    title: "Recovery scams",
    summary: "Fraudsters contact people who were already scammed and offer to recover the money for a fee. This is a second scam.",
    source: { label: "Telkom", url: "https://intouch.telkom.co.za/blog/how-to-spot-a-scam-and-protect-yourself/451" },
  },
  {
    id: "p10",
    type: REPORT_TYPES[1],
    title: "Fake SARS, courier and bank messages",
    summary: "Phishing in South Africa often pretends to be SARS tax refunds, banks, couriers, insurers or government departments, and asks for your login details, OTP or a fee.",
    source: { label: "The Cyber Helpline", url: "https://thecyberhelpline.com/guides/phishing-za" },
  },
];

// ---------- Small UI helpers ----------

type Tab = "home" | "check" | "report" | "board" | "track" | "learn";
const TABS: { id: Tab; label: string }[] = [
  { id: "home", label: "Home" },
  { id: "check", label: "Scam Checker" },
  { id: "report", label: "Report" },
  { id: "board", label: "Warning Board" },
  { id: "track", label: "Track" },
  { id: "learn", label: "Stay Safe" },
];

const STATUS_LABEL: Record<Status, string> = {
  pending: "Pending review",
  verified: "Verified as a scam",
  inconclusive: "Inconclusive",
};

const SEV_LABEL: Record<Severity, string> = { hard: "Major red flag", warn: "Warning sign", minor: "Minor sign" };

function Gauge({ score, level }: { score: number; level: Level }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  return (
    <svg viewBox="0 0 120 120" className={"gauge lvl-" + level} role="img" aria-label={"Risk score " + score + " out of 100"}>
      <circle cx="60" cy="60" r={r} className="g-bg" />
      <circle cx="60" cy="60" r={r} className="g-fg" strokeDasharray={c} strokeDashoffset={c * (1 - score / 100)} transform="rotate(-90 60 60)" />
      <text x="60" y="58" textAnchor="middle" className="g-num">{score}</text>
      <text x="60" y="76" textAnchor="middle" className="g-sub">/ 100</text>
    </svg>
  );
}

async function shareOrCopy(title: string, text: string): Promise<string> {
  try {
    const nav = navigator as Navigator & { share?: (d: { title?: string; text?: string }) => Promise<void> };
    if (typeof nav.share === "function") {
      await nav.share({ title, text });
      return "Shared";
    }
    await navigator.clipboard.writeText(text);
    return "Copied to clipboard";
  } catch {
    return "";
  }
}

// ---------- Tabs ----------

function HomeTab({ go }: { go: (t: Tab) => void }) {
  const features: { t: string; d: string; tab: Tab }[] = [
    { t: "Scam Checker", d: "Paste a suspicious SMS, WhatsApp, email or job advert and see the warning signs and risky links.", tab: "check" },
    { t: "Scam Reporting", d: "Report a scam with its type, description and evidence so others can be warned.", tab: "report" },
    { t: "Community Warning Board", d: "Read reviewed scam warnings, including published FSCA alerts.", tab: "board" },
    { t: "Report Tracking", d: "Use your reference number to see if a report is pending, verified or inconclusive.", tab: "track" },
    { t: "Stay Safe guide", d: "Learn the risk indicators and exactly what to do if you have been scammed.", tab: "learn" },
  ];
  return (
    <div>
      <section className="hero">
        <span className="pill">Free · Private · Made for South Africans</span>
        <h1>Check it before you pay it.</h1>
        <p>
          Fake job offers, investment schemes, phishing messages and online sellers cost South Africans millions. Paste the message, and VerifyFirst shows you the warning signs in seconds.
        </p>
        <div className="row">
          <button className="btn pri" onClick={() => go("check")}>Check a message</button>
          <button className="btn" onClick={() => go("report")}>Report a scam</button>
        </div>
      </section>
      <div className="grid">
        {features.map((f) => (
          <button key={f.t} className="card feat" onClick={() => go(f.tab)}>
            <h3>{f.t}</h3>
            <p>{f.d}</p>
          </button>
        ))}
      </div>
      <section className="card">
        <h3>How it works</h3>
        <ol className="steps">
          <li>Paste the message, link or job advert you received.</li>
          <li>VerifyFirst looks for known South African scam patterns and checks any links for fake-site tricks.</li>
          <li>You get a risk score, the reasons, and clear next steps. Nothing you paste leaves your device.</li>
        </ol>
        <p className="muted small">
          VerifyFirst is a guide, not a guarantee. A low score does not prove something is safe. When in doubt, contact the real organisation using details you find yourself.
        </p>
      </section>
    </div>
  );
}

function CheckTab({
  text,
  setText,
  result,
  setResult,
  onReport,
  flash,
}: {
  text: string;
  setText: (v: string) => void;
  result: Analysis | null;
  setResult: (a: Analysis | null) => void;
  onReport: (a: Analysis) => void;
  flash: (m: string) => void;
}) {
  const [err, setErr] = useState("");

  function run() {
    if (text.trim().length < 8) {
      setErr("Paste a message, link or job advert first (at least a few words).");
      return;
    }
    setErr("");
    setResult(analyse(text));
  }

  async function share() {
    if (!result) return;
    const msg = "VerifyFirst: " + LEVEL_UI[result.level].title + " (score " + result.score + "/100). Check suspicious messages before you pay.";
    const out = await shareOrCopy("VerifyFirst result", msg);
    if (out) flash(out);
  }

  const advice = result ? (result.category ? ADVICE[result.category] : GENERIC_ADVICE) : [];

  return (
    <div className="two">
      <section className="card">
        <h2>Paste your message</h2>
        <p className="muted small">Try a sample:</p>
        <div className="row wrap">
          {SAMPLES.map((s) => (
            <button
              key={s.label}
              className="chip btnchip"
              onClick={() => {
                setText(s.text);
                setResult(analyse(s.text));
                setErr("");
              }}
            >
              {s.label}
            </button>
          ))}
        </div>
        <textarea
          className="in area"
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste the suspicious SMS, WhatsApp message, email or job advert here…"
          rows={9}
        />
        <div className="between muted small">
          <span>{text.length} characters</span>
          <button
            className="link"
            onClick={() => {
              setText("");
              setResult(null);
              setErr("");
            }}
          >
            Clear
          </button>
        </div>
        {err && <p className="err">{err}</p>}
        <button className="btn pri block" onClick={run}>Analyse message</button>
        <p className="muted small">Runs on your phone or computer only. Never paste passwords, PINs or OTPs.</p>
      </section>

      <section>
        {!result && (
          <div className="card empty">
            <h3>Your result appears here</h3>
            <p className="muted">Paste a message and tap Analyse, or try one of the samples.</p>
          </div>
        )}
        {result && (
          <div className={"card result lvl-" + result.level}>
            <div className="gaugeRow">
              <Gauge score={result.score} level={result.level} />
              <div>
                <h2 className="lvlTitle">{LEVEL_UI[result.level].title}</h2>
                <p className="muted">{LEVEL_UI[result.level].sub}</p>
                {result.category && <span className="chip">Looks like: {result.category}</span>}
              </div>
            </div>

            {result.findings.length > 0 && (
              <>
                <h3>Warning signs found</h3>
                <ul className="list">
                  {result.findings.map((f) => (
                    <li key={f.id} className={"find sev-" + f.sev}>
                      <div className="between">
                        <strong>{f.label}</strong>
                        <span className={"tag sev-" + f.sev}>{SEV_LABEL[f.sev]}</span>
                      </div>
                      {f.evidence && <p className="ev">Found: “{f.evidence}”</p>}
                      <p className="muted small">{f.why}</p>
                    </li>
                  ))}
                </ul>
              </>
            )}

            {result.links.length > 0 && (
              <>
                <h3>Links checked</h3>
                <ul className="list">
                  {result.links.map((l) => (
                    <li key={l.raw} className="find">
                      <strong className="break">{l.host}</strong>
                      {l.note && <p className="muted small">{l.note}</p>}
                      {l.issues.length === 0 && !l.note && <p className="muted small">No obvious trick found in this address, but it can still be risky. Do not enter any login or payment details.</p>}
                      {l.issues.map((i) => (
                        <p key={i.text} className="small bad">• {i.text}</p>
                      ))}
                    </li>
                  ))}
                </ul>
              </>
            )}

            {result.reassure.length > 0 && (
              <ul className="list">
                {result.reassure.map((r) => (
                  <li key={r} className="find okbox small">✓ {r}</li>
                ))}
              </ul>
            )}

            {result.findings.length === 0 && result.links.length === 0 && (
              <p className="muted">No known scam wording or risky links were detected. Scammers change their wording often, so if something still feels wrong, trust that feeling and verify.</p>
            )}

            <h3>What to do</h3>
            <ul className="bul">
              {advice.map((a) => (
                <li key={a}>{a}</li>
              ))}
            </ul>

            <div className="row wrap">
              {result.score >= 15 && <button className="btn pri" onClick={() => onReport(result)}>Report this scam</button>}
              <button className="btn" onClick={share}>Share warning</button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}

function ReportTab({
  draft,
  setDraft,
  onSubmit,
  go,
  flash,
}: {
  draft: Draft;
  setDraft: (d: Draft) => void;
  onSubmit: (d: Draft) => Report | null;
  go: (t: Tab) => void;
  flash: (m: string) => void;
}) {
  const [err, setErr] = useState("");
  const [done, setDone] = useState<Report | null>(null);

  function set<K extends keyof Draft>(k: K, v: Draft[K]) {
    setDraft({ ...draft, [k]: v });
  }

  async function pickFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    if (!f.type.startsWith("image/")) {
      setErr("Please choose an image (screenshot).");
      return;
    }
    try {
      const small = await shrinkImage(f);
      setDraft({ ...draft, screenshot: small });
      setErr("");
    } catch {
      setErr("Could not read that image. You can describe it in the evidence box instead.");
    }
  }

  function submit() {
    if (draft.title.trim().length < 5) return setErr("Give your report a short title (at least 5 characters).");
    if (draft.description.trim().length < 30) return setErr("Describe what happened in at least a sentence or two (30+ characters).");
    if (!draft.agree) return setErr("Please tick the box to confirm.");
    const r = onSubmit(draft);
    if (!r) return setErr("Could not save the report on this device. Your browser storage may be full or blocked.");
    setErr("");
    setDone(r);
  }

  if (done) {
    return (
      <section className="card center">
        <div className="bigok">✓</div>
        <h2>Report saved</h2>
        <p className="muted">Your reference number is:</p>
        <p className="ref">{done.ref}</p>
        <div className="row wrap center">
          <button
            className="btn"
            onClick={() => {
              navigator.clipboard.writeText(done.ref).then(() => flash("Reference copied"), () => flash("Copy failed"));
            }}
          >
            Copy reference
          </button>
          <button className="btn pri" onClick={() => go("track")}>Track this report</button>
        </div>
        <div className="note">
          <strong>If you lost money or shared your details:</strong>
          <ul className="bul">
            <li>Call your bank now, using the number on the back of your card.</li>
            <li>Open a case at your nearest police station (SAPS Crime Stop: 08600 10111).</li>
            <li>Keep screenshots and proof of payment.</li>
          </ul>
        </div>
        <button
          className="link"
          onClick={() => {
            setDraft(EMPTY_DRAFT);
            setDone(null);
          }}
        >
          Report another scam
        </button>
      </section>
    );
  }

  return (
    <section className="card">
      <h2>Report a scam</h2>
      <p className="muted small">
        This warns others and helps you keep a record. It does not replace a police case or telling your bank. Do not include passwords, PINs, OTPs or ID numbers. Obvious ones are removed automatically.
      </p>

      <label className="field">
        <span>Type of scam</span>
        <select className="in" value={draft.type} onChange={(e) => set("type", e.target.value)}>
          {REPORT_TYPES.map((t) => (
            <option key={t}>{t}</option>
          ))}
        </select>
      </label>

      <label className="field">
        <span>Short title</span>
        <input className="in" value={draft.title} maxLength={90} onChange={(e) => set("title", e.target.value)} placeholder="e.g. Fake cashier job asking for R350" />
      </label>

      <label className="field">
        <span>What happened?</span>
        <textarea className="in area" rows={6} value={draft.description} onChange={(e) => set("description", e.target.value)} placeholder="Paste the message or describe what they said and asked for." />
      </label>

      <div className="two2">
        <label className="field">
          <span>How were you contacted?</span>
          <select className="in" value={draft.channel} onChange={(e) => set("channel", e.target.value)}>
            {CHANNELS.map((c) => (
              <option key={c}>{c}</option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Date it happened (optional)</span>
          <input type="date" className="in" value={draft.date} onChange={(e) => set("date", e.target.value)} />
        </label>
      </div>

      <label className="field">
        <span>Scammer’s number, email, website or social handle (optional)</span>
        <input className="in" value={draft.identifier} onChange={(e) => set("identifier", e.target.value)} placeholder="e.g. 072 123 4567 or fake-jobs.xyz" />
      </label>

      <label className="field">
        <span>Money lost in rand (optional)</span>
        <input className="in" inputMode="numeric" value={draft.amount} onChange={(e) => set("amount", e.target.value.replace(/[^\d]/g, ""))} placeholder="0" />
      </label>

      <label className="field">
        <span>Supporting evidence (optional)</span>
        <textarea className="in area" rows={3} value={draft.evidence} onChange={(e) => set("evidence", e.target.value)} placeholder="Links, payment references, account names, other details" />
      </label>

      <label className="field">
        <span>Screenshot (optional)</span>
        <input type="file" accept="image/*" className="in" onChange={pickFile} />
      </label>
      {draft.screenshot && (
        <div className="shot">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src={draft.screenshot} alt="Screenshot preview" />
          <button className="link" onClick={() => set("screenshot", "")}>Remove screenshot</button>
        </div>
      )}

      <label className="check">
        <input type="checkbox" checked={draft.agree} onChange={(e) => set("agree", e.target.checked)} />
        <span>I have not included passwords, PINs, OTPs or ID numbers, and I understand I should also tell my bank and SAPS if I lost money.</span>
      </label>

      {err && <p className="err">{err}</p>}
      <button className="btn pri block" onClick={submit}>Submit report</button>
    </section>
  );
}

function BoardTab({ items, flash }: { items: BoardItem[]; flash: (m: string) => void }) {
  const [q, setQ] = useState("");
  const [type, setType] = useState("All");
  const list = items.filter((i) => {
    if (type !== "All" && i.type !== type) return false;
    const hay = (i.title + " " + i.summary + " " + i.type).toLowerCase();
    return hay.includes(q.trim().toLowerCase());
  });

  async function share(i: BoardItem) {
    const out = await shareOrCopy("Scam warning: " + i.title, "Scam warning: " + i.title + ". " + i.summary + " (via VerifyFirst)");
    if (out) flash(out);
  }

  return (
    <div>
      <section className="card">
        <h2>Community Warning Board</h2>
        <p className="muted small">
          Published warnings from the FSCA, banks and news sources, plus reports marked as verified on this device. Always confirm investments and companies at fsca.co.za.
        </p>
        <div className="two2">
          <input className="in" placeholder="Search warnings…" value={q} onChange={(e) => setQ(e.target.value)} />
          <select className="in" value={type} onChange={(e) => setType(e.target.value)}>
            <option>All</option>
            {REPORT_TYPES.map((t) => (
              <option key={t}>{t}</option>
            ))}
          </select>
        </div>
      </section>
      {list.length === 0 && <p className="muted center">No warnings match your search.</p>}
      {list.map((i) => (
        <article key={i.id} className="card warn">
          <div className="between wrap">
            <span className="chip">{i.type}</span>
            <span className="tag ok">{i.local ? "Verified on this device" : "Published warning"}</span>
          </div>
          <h3>{i.title}</h3>
          <p>{i.summary}</p>
          <div className="between muted small wrap">
            <span>
              {i.date ? i.date + " · " : ""}
              {i.source ? (
                <a href={i.source.url} target="_blank" rel="noopener noreferrer">Source: {i.source.label}</a>
              ) : (
                "Community report"
              )}
            </span>
            <button className="link" onClick={() => share(i)}>Share</button>
          </div>
        </article>
      ))}
    </div>
  );
}

function TrackTab({
  reports,
  reviewer,
  setReviewer,
  update,
  flash,
}: {
  reports: Report[];
  reviewer: boolean;
  setReviewer: (v: boolean) => void;
  update: (ref: string, status: Status, note: string) => void;
  flash: (m: string) => void;
}) {
  const [code, setCode] = useState("");
  const [looked, setLooked] = useState("");
  const found = looked ? reports.find((r) => r.ref === looked) : undefined;

  function unlock() {
    if (reviewer) return setReviewer(false);
    const pin = window.prompt("Enter reviewer PIN");
    if (pin === REVIEWER_PIN) {
      setReviewer(true);
      flash("Reviewer mode on");
    } else if (pin !== null) {
      flash("Wrong PIN");
    }
  }

  return (
    <div>
      <section className="card">
        <h2>Track a report</h2>
        <p className="muted small">Enter the reference number you received when you submitted (it looks like VF-AB12CD).</p>
        <div className="row">
          <input className="in" value={code} onChange={(e) => setCode(e.target.value.toUpperCase())} placeholder="VF-XXXXXX" />
          <button className="btn pri" onClick={() => setLooked(code.trim())}>Look up</button>
        </div>
        {looked && !found && <p className="err">No report with that reference was found on this device. Reports are stored on the device they were submitted from.</p>}
        {found && <ReportCard r={found} />}
      </section>

      <section className="card">
        <h3>Reports on this device ({reports.length})</h3>
        {reports.length === 0 && <p className="muted">You have not submitted any reports yet.</p>}
        {reports.map((r) => (
          <div key={r.ref} className="find">
            <ReportCard r={r} />
            {reviewer && (
              <div className="reviewer">
                <label className="field">
                  <span>Set status</span>
                  <select className="in" value={r.status} onChange={(e) => update(r.ref, e.target.value as Status, r.note)}>
                    <option value="pending">Pending review</option>
                    <option value="verified">Verified as a scam</option>
                    <option value="inconclusive">Inconclusive</option>
                  </select>
                </label>
                <label className="field">
                  <span>Reviewer note</span>
                  <input className="in" defaultValue={r.note} onBlur={(e) => update(r.ref, r.status, e.target.value)} placeholder="Why this status?" />
                </label>
              </div>
            )}
          </div>
        ))}
        <button className="link" onClick={unlock}>{reviewer ? "Turn off reviewer mode" : "Reviewer mode"}</button>
      </section>
    </div>
  );
}

function ReportCard({ r }: { r: Report }) {
  return (
    <div>
      <div className="between wrap">
        <strong className="ref sm">{r.ref}</strong>
        <span className={"tag st-" + r.status}>{STATUS_LABEL[r.status]}</span>
      </div>
      <p><strong>{r.title}</strong></p>
      <p className="muted small">{r.type} · submitted {new Date(r.created).toLocaleDateString("en-ZA")}</p>
      <ol className="timeline">
        <li className="done">Submitted</li>
        <li className={r.status === "pending" ? "now" : "done"}>Under review</li>
        <li className={r.status === "pending" ? "" : "done"}>{r.status === "pending" ? "Outcome" : STATUS_LABEL[r.status]}</li>
      </ol>
      {r.note && <p className="small">Reviewer note: {r.note}</p>}
    </div>
  );
}

const RISK_INDICATORS: { t: string; d: string }[] = [
  { t: "Upfront fees", d: "You are asked to pay for a job, loan, prize or ‘release’ of money. Real employers never charge you to work for them." },
  { t: "Pressure to act now", d: "Countdowns, ‘last chance’ and threats of a closed account are meant to stop you thinking." },
  { t: "Suspicious links", d: "Look-alike bank names, shortened links and strange endings such as .xyz or .top. Type the address yourself." },
  { t: "Guaranteed returns", d: "Risk-free profit does not exist. The FSCA lists unrealistic returns as a main warning sign." },
  { t: "Requests for PIN or OTP", d: "Banks never ask for your PIN, OTP, password or CVV by message or phone call." },
  { t: "Untraceable payment", d: "Vouchers, cash-send, e-wallets, airtime and crypto are hard to get back." },
  { t: "Chat-app recruiting", d: "Job offers that arrive on WhatsApp or Telegram with no company email or website deserve extra checking." },
  { t: "Secrecy", d: "Anyone who says ‘don’t tell your family or the bank’ is protecting themselves, not you." },
];

const REPORT_CHANNELS: { name: string; detail: string; href?: string; label?: string }[] = [
  { name: "Police (SAPS)", detail: "Open a case at your nearest police station. You can also call Crime Stop.", href: "tel:0860010111", label: "08600 10111" },
  { name: "Your bank", detail: "Call the fraud number on the back of your card straight away. Speed matters when trying to stop a payment." },
  { name: "FSCA Ethics and Fraud Hotline", detail: "For fake investments and unlicensed financial service providers.", href: "tel:0800313626", label: "0800 313 626" },
  { name: "FSCA online and email", detail: "Report online or by email, and check the warning list and FSP search.", href: "https://www.fsca.co.za", label: "fsca.co.za · fsca@behonest.co.za" },
  { name: "Department of Employment and Labour", detail: "Report fake job adverts and recruitment fraud." },
  { name: "SAFPS Protective Registration", detail: "If you shared your ID, ask about protective registration against identity fraud.", href: "https://www.safps.org.za", label: "safps.org.za" },
  { name: "Your mobile provider", detail: "For SIM swaps or a number that suddenly lost signal. Use the official number, not one from a message." },
  { name: "SABRIC", detail: "Banking industry guidance on staying safe.", href: "https://www.sabric.co.za", label: "sabric.co.za" },
];

function LearnTab() {
  return (
    <div>
      <section className="card">
        <h2>Risk indicators</h2>
        <div className="grid">
          {RISK_INDICATORS.map((r) => (
            <div key={r.t} className="mini">
              <h4>{r.t}</h4>
              <p className="muted small">{r.d}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="card">
        <h2>If you have been scammed</h2>
        <ol className="steps">
          <li>Stop all contact with the scammer. Do not send more money, even for ‘recovery’.</li>
          <li>Call your bank immediately and ask them to block your card or profile and try to stop the payment.</li>
          <li>If your phone lost signal for no reason, call your mobile provider (possible SIM swap).</li>
          <li>Open a case at SAPS and keep the case number.</li>
          <li>Save screenshots, numbers, links and proof of payment.</li>
          <li>If your ID was shared, consider SAFPS Protective Registration and check your free annual credit report for accounts you do not recognise.</li>
          <li>Report it here and warn friends and family.</li>
        </ol>
      </section>

      <section className="card">
        <h2>Where to report</h2>
        {REPORT_CHANNELS.map((c) => (
          <div key={c.name} className="find">
            <strong>{c.name}</strong>
            <p className="muted small">{c.detail}</p>
            {c.href && c.label && (
              <a className="small" href={c.href} target={c.href.startsWith("http") ? "_blank" : undefined} rel="noopener noreferrer">{c.label}</a>
            )}
          </div>
        ))}
      </section>

      <section className="card">
        <h2>Check before you trust</h2>
        <ul className="bul">
          <li>Company: search it on the CIPC website (cipc.co.za) and search its name plus the word scam.</li>
          <li>Investments and advisers: confirm authorisation on the FSCA website (fsca.co.za) and read its warning list.</li>
          <li>Job adverts: apply on the company’s own website or a trusted job portal.</li>
          <li>Loans: the lender should be registered with the National Credit Regulator (ncr.org.za).</li>
          <li>Never pay to get a job, loan or prize.</li>
        </ul>
      </section>
    </div>
  );
}

// ---------- Page ----------

export default function Page() {
  const [tab, setTab] = useState<Tab>("home");
  const [text, setText] = useState("");
  const [result, setResult] = useState<Analysis | null>(null);
  const [draft, setDraft] = useState<Draft>(EMPTY_DRAFT);
  const [reports, setReports] = useState<Report[]>(loadReports);
  const [reviewer, setReviewer] = useState(false);
  const [toast, setToast] = useState("");

  function flash(m: string) {
    setToast(m);
    window.setTimeout(() => setToast(""), 2200);
  }

  function go(t: Tab) {
    setTab(t);
    window.scrollTo({ top: 0 });
  }

  function reportFromAnalysis(a: Analysis) {
    const firstLink = a.links.find((l) => !l.official);
    setDraft({
      ...EMPTY_DRAFT,
      type: a.category ? CATEGORY_TO_TYPE[a.category] : REPORT_TYPES[REPORT_TYPES.length - 1],
      title: a.category ? a.category + " message" : "",
      description: text.trim().slice(0, 1500),
      identifier: firstLink ? firstLink.host : a.phones[0] || "",
    });
    go("report");
  }

  function submitReport(d: Draft): Report | null {
    const r: Report = {
      ref: makeRef(),
      type: d.type,
      title: redact(d.title.trim()),
      description: redact(d.description.trim()),
      channel: d.channel,
      identifier: d.identifier.trim(),
      amount: d.amount,
      date: d.date,
      evidence: redact(d.evidence.trim()),
      screenshot: d.screenshot,
      status: "pending",
      created: new Date().toISOString(),
      note: "",
    };
    const next = [r, ...reports];
    if (!saveReports(next)) return null;
    setReports(next);
    setDraft(EMPTY_DRAFT);
    return r;
  }

  function updateReport(ref: string, status: Status, note: string) {
    const next = reports.map((r) => (r.ref === ref ? { ...r, status, note } : r));
    saveReports(next);
    setReports(next);
  }

  const boardItems: BoardItem[] = [
    ...reports
      .filter((r) => r.status === "verified")
      .map((r) => ({
        id: r.ref,
        type: r.type,
        title: r.title,
        summary: r.description.length > 280 ? r.description.slice(0, 277) + "…" : r.description,
        date: new Date(r.created).toLocaleDateString("en-ZA"),
        local: true,
      })),
    ...PUBLIC_WARNINGS,
  ];

  return (
    <div className="vf">
      <style dangerouslySetInnerHTML={{ __html: CSS }} />
      <header className="top">
        <div className="wrap">
          <button className="brand" onClick={() => go("home")} aria-label="VerifyFirst home">
            <span className="logo">🛡</span>
            <span>Verify<b>First</b></span>
          </button>
          <nav className="nav" aria-label="Main">
            {TABS.map((t) => (
              <button key={t.id} className={"navbtn" + (tab === t.id ? " on" : "")} onClick={() => go(t.id)}>
                {t.label}
              </button>
            ))}
          </nav>
        </div>
      </header>

      <main className="wrap main">
        {tab === "home" && <HomeTab go={go} />}
        {tab === "check" && <CheckTab text={text} setText={setText} result={result} setResult={setResult} onReport={reportFromAnalysis} flash={flash} />}
        {tab === "report" && <ReportTab draft={draft} setDraft={setDraft} onSubmit={submitReport} go={go} flash={flash} />}
        {tab === "board" && <BoardTab items={boardItems} flash={flash} />}
        {tab === "track" && <TrackTab reports={reports} reviewer={reviewer} setReviewer={setReviewer} update={updateReport} flash={flash} />}
        {tab === "learn" && <LearnTab />}
      </main>

      <footer className="wrap foot">
        <p>
          VerifyFirst is an awareness tool and gives no legal or financial advice. In an emergency, call your bank and SAPS. Reports and tracking are stored in this browser only.
        </p>
      </footer>

      {toast && <div className="toast" role="status">{toast}</div>}
    </div>
  );
}

const CSS = `
:root{--bg:#0b1020;--card:#121a30;--card2:#0e1528;--line:#22305a;--text:#e8edf9;--muted:#9aa7c7;--pri:#6366f1;--pri2:#818cf8;--ok:#34d399;--warn:#f59e0b;--bad:#ef4444}
html,body{margin:0;background:var(--bg)}
.vf{min-height:100vh;color:var(--text);font-family:system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;line-height:1.55;background:radial-gradient(900px 400px at 80% -10%,rgba(99,102,241,.18),transparent),var(--bg)}
.vf *{box-sizing:border-box}
.vf h1,.vf h2,.vf h3,.vf h4,.vf p,.vf ul,.vf ol{margin:0}
.vf a{color:var(--pri2)}
.wrap{max-width:1040px;margin:0 auto;padding:0 16px}
.top{position:sticky;top:0;z-index:20;background:rgba(11,16,32,.92);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.top .wrap{display:flex;align-items:center;gap:16px;padding-top:10px;padding-bottom:10px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:8px;background:none;border:0;color:var(--text);font-size:18px;cursor:pointer;padding:0}
.brand b{color:var(--pri2)}
.logo{display:grid;place-items:center;width:32px;height:32px;border-radius:10px;background:rgba(99,102,241,.2)}
.nav{display:flex;gap:6px;overflow-x:auto;flex:1;scrollbar-width:none;padding-bottom:2px}
.nav::-webkit-scrollbar{display:none}
.navbtn{white-space:nowrap;background:none;border:1px solid transparent;color:var(--muted);padding:7px 12px;border-radius:999px;font-size:14px;cursor:pointer}
.navbtn.on{color:#fff;background:var(--pri);}
.navbtn:hover:not(.on){color:var(--text);border-color:var(--line)}
.main{padding-top:20px;padding-bottom:28px;display:block}
.main>div>*+*,.main>section+*,.main>article+*{margin-top:16px}
.hero{padding:26px 0 8px}
.hero h1{font-size:clamp(28px,6vw,44px);line-height:1.1;margin:12px 0}
.hero p{color:var(--muted);max-width:620px;margin-bottom:18px}
.pill{display:inline-block;font-size:12px;color:var(--ok);border:1px solid rgba(52,211,153,.4);background:rgba(52,211,153,.08);padding:4px 10px;border-radius:999px}
.row{display:flex;gap:10px;align-items:center}
.row.wrap,.wrap.row{flex-wrap:wrap}
.center{text-align:center;justify-content:center}
.between{display:flex;justify-content:space-between;align-items:center;gap:10px}
.between.wrap{flex-wrap:wrap}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px}
.card>*+*{margin-top:12px}
.card h2{font-size:20px}.card h3{font-size:17px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin:18px 0}
.feat{text-align:left;color:var(--text);cursor:pointer;font:inherit;transition:border-color .15s,transform .15s}
.feat:hover{border-color:var(--pri2);transform:translateY(-2px)}
.feat p{color:var(--muted);font-size:14px}
.mini{background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:12px}
.mini h4{margin-bottom:4px}
.two{display:grid;grid-template-columns:1fr;gap:16px}
@media(min-width:860px){.two{grid-template-columns:1fr 1fr;align-items:start}}
.two2{display:grid;grid-template-columns:1fr;gap:12px}
@media(min-width:620px){.two2{grid-template-columns:1fr 1fr}}
.btn{border:1px solid var(--line);background:var(--card2);color:var(--text);padding:11px 16px;border-radius:12px;font-size:15px;cursor:pointer;font-weight:600}
.btn:hover{border-color:var(--pri2)}
.btn.pri{background:var(--pri);border-color:var(--pri);color:#fff}
.btn.pri:hover{background:#5457e6}
.btn.block{width:100%}
.link{background:none;border:0;color:var(--pri2);cursor:pointer;font-size:14px;padding:2px 0;text-decoration:underline}
.chip{display:inline-block;font-size:12px;padding:4px 10px;border-radius:999px;background:rgba(99,102,241,.16);color:var(--pri2);border:1px solid rgba(99,102,241,.35)}
.btnchip{cursor:pointer;font-size:13px}
.btnchip:hover{background:rgba(99,102,241,.3)}
.tag{font-size:11px;padding:3px 8px;border-radius:999px;border:1px solid var(--line);white-space:nowrap}
.tag.sev-hard{color:#fecaca;border-color:rgba(239,68,68,.5);background:rgba(239,68,68,.12)}
.tag.sev-warn{color:#fde68a;border-color:rgba(245,158,11,.5);background:rgba(245,158,11,.12)}
.tag.sev-minor{color:var(--muted)}
.tag.ok,.tag.st-verified{color:#a7f3d0;border-color:rgba(52,211,153,.5);background:rgba(52,211,153,.1)}
.tag.st-pending{color:#fde68a;border-color:rgba(245,158,11,.5);background:rgba(245,158,11,.1)}
.tag.st-inconclusive{color:var(--muted)}
.muted{color:var(--muted)}.small{font-size:13px}.bad{color:#fecaca}
.err{color:#fecaca;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.4);padding:8px 12px;border-radius:10px;font-size:14px}
.field{display:block}
.field>span{display:block;font-size:13px;color:var(--muted);margin-bottom:5px}
.in{width:100%;background:var(--card2);border:1px solid var(--line);color:var(--text);padding:11px 12px;border-radius:12px;font:inherit;font-size:15px}
.in:focus{outline:2px solid var(--pri2);outline-offset:1px}
.area{resize:vertical;min-height:110px}
.check{display:flex;gap:10px;align-items:flex-start;font-size:14px;color:var(--muted)}
.check input{margin-top:4px}
.list{list-style:none;padding:0;display:grid;gap:10px}
.find{background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:12px;list-style:none}
.find>*+*{margin-top:4px}
.find.sev-hard{border-left:3px solid var(--bad)}.find.sev-warn{border-left:3px solid var(--warn)}
.okbox{border-color:rgba(52,211,153,.4);color:#a7f3d0}
.ev{font-size:13px;color:var(--text);opacity:.85;word-break:break-word}
.break{word-break:break-all}
.bul{padding-left:20px;display:grid;gap:6px}
.steps{padding-left:22px;display:grid;gap:8px}
.gaugeRow{display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.gauge{width:120px;height:120px;flex:none}
.g-bg{fill:none;stroke:var(--line);stroke-width:10}
.g-fg{fill:none;stroke-width:10;stroke-linecap:round;transition:stroke-dashoffset .6s}
.g-num{fill:var(--text);font-size:30px;font-weight:700}
.g-sub{fill:var(--muted);font-size:11px}
.lvl-safe .g-fg{stroke:var(--ok)}.lvl-caution .g-fg{stroke:var(--warn)}.lvl-likely .g-fg{stroke:#f97316}.lvl-critical .g-fg{stroke:var(--bad)}
.result.lvl-safe{border-color:rgba(52,211,153,.5)}.result.lvl-caution{border-color:rgba(245,158,11,.5)}.result.lvl-likely{border-color:rgba(249,115,22,.55)}.result.lvl-critical{border-color:rgba(239,68,68,.6)}
.lvl-safe .lvlTitle{color:var(--ok)}.lvl-caution .lvlTitle{color:var(--warn)}.lvl-likely .lvlTitle{color:#fb923c}.lvl-critical .lvlTitle{color:#f87171}
.empty{text-align:center;padding:40px 18px}
.warn h3{margin-top:10px}
.ref{font-size:28px;font-weight:800;letter-spacing:2px;color:var(--pri2)}
.ref.sm{font-size:16px;letter-spacing:1px}
.bigok{width:56px;height:56px;margin:0 auto;display:grid;place-items:center;border-radius:50%;background:rgba(52,211,153,.15);color:var(--ok);font-size:28px}
.note{text-align:left;background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:12px}
.shot img{max-width:100%;max-height:220px;border-radius:10px;border:1px solid var(--line);display:block;margin-bottom:6px}
.timeline{list-style:none;padding:0;display:flex;gap:8px;margin-top:10px;font-size:12px;color:var(--muted)}
.timeline li{flex:1;border-top:3px solid var(--line);padding-top:6px}
.timeline li.done{border-color:var(--ok);color:var(--text)}
.timeline li.now{border-color:var(--warn);color:var(--text)}
.reviewer{margin-top:10px;display:grid;gap:10px;border-top:1px dashed var(--line);padding-top:10px}
.foot{padding-bottom:40px;color:var(--muted);font-size:12px}
.toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:#0b1020;border:1px solid var(--pri2);color:var(--text);padding:10px 16px;border-radius:999px;font-size:14px;z-index:50}
`;
