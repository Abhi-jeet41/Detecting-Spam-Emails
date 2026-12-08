export type Analysis = {
  id?: number;
  classification: "HAM" | "SPAM" | "PHISHING" | "SUSPICIOUS";
  risk_level: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  spam_probability: number;
  phishing_score: number;
  confidence: number;
  processing_ms: number;
  word_count: number;
  character_count: number;
  url_count: number;
  sender: string;
  subject: string;
  indicators: Array<{ code: string; label: string; severity: string; evidence: string }>;
  suspicious_urls: string[];
  explanation: string[];
  model_version: string;
  created_at?: string;
};

export type User = {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: "user" | "admin";
  theme: "light" | "dark";
  is_active: boolean;
};
