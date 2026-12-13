export interface User {
  id: number;
  name: string;
  email: string;
  password: string;
  is_admin: boolean;
  created_at: Date;
}

export interface ContactMessage {
  id: number;
  name: string;
  email: string;
  subject: string;
  message: string;
  created_at: Date;
}

export interface SecurityAdvisory {
  id: number;
  title: string;
  cve_id: string | null;
  severity: string;
  source: string;
  author: string;
  summary: string;
  external_url: string;
  published_date: Date;
  created_at: Date;
}

export interface AttackSection {
  heading: string;
  body: string;
}

export interface ThreatVector {
  id: number;
  slug: string;
  title: string;
  category: string;
  card_img: string | null;
  hero_img: string | null;
  desc: string;
  long_title: string;
  intro: string;
  sections: AttackSection[];
  external_link: string | null;
  source_name: string;
  last_updated: Date;
  is_emerging: boolean;
}

export interface ThreatIntelUpdate {
  id: number;
  vector_slug: string | null;
  title: string;
  update_type: string;
  summary: string;
  technical_details: string | null;
  iocs: string | null;
  cve_id: string | null;
  source_name: string;
  source_url: string;
  published_date: Date;
  created_at: Date;
}

export interface ScanMeta {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total_engines: number;
  sha256: string;
}

export interface PaginationResult<T> {
  items: T[];
  total: number;
  page: number;
  per_page: number;
  pages: number;
  has_prev: boolean;
  has_next: boolean;
  prev_num: number;
  next_num: number;
  iter_pages: () => (number | null)[];
}

export type FlashMessage = [string, string];
