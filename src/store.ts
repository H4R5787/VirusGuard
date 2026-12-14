import bcrypt from 'bcryptjs';
import { ATTACKS } from './attackData.js';
import type {
  ContactMessage,
  PaginationResult,
  SecurityAdvisory,
  ThreatIntelUpdate,
  ThreatVector,
  User,
} from './types.js';

const VECTOR_CATEGORIES: Record<string, string> = {
  Ransomware: 'Malware & Ransomware',
  SQL_Injection: 'Web Application Security',
  Cross_Site_Scripting: 'Web Application Security',
  Command_Execution: 'System & Network Exploitation',
  Trojan_horse: 'Malware & Ransomware',
  Spyware: 'Malware & Ransomware',
  Worm: 'System & Network Exploitation',
  Adware: 'Malware & Ransomware',
  Keyloggers: 'Identity & Social Engineering',
  Phishing: 'Identity & Social Engineering',
  Rootkits: 'System & Network Exploitation',
  Cryptojacking: 'Emerging Cyber Threats',
};

class InMemoryStore {
  users: User[] = [];
  contactMessages: ContactMessage[] = [];
  securityAdvisories: SecurityAdvisory[] = [];
  threatVectors: ThreatVector[] = [];
  threatIntelUpdates: ThreatIntelUpdate[] = [];

  private nextUserId = 1;
  private nextMessageId = 1;
  private nextAdvisoryId = 1;
  private nextVectorId = 1;
  private nextIntelUpdateId = 1;

  seedInitialData(): void {
    this.seedBaselineVectors();

    const adminEmail = (process.env.ADMIN_EMAIL || 'Admin@gmail.com').trim().toLowerCase();
    const adminPassword = (process.env.ADMIN_PASSWORD || 'admin').trim();

    const existingAdmin = this.findUserByEmail(adminEmail);
    if (existingAdmin) {
      existingAdmin.is_admin = true;
    } else if (this.users.length === 0) {
      this.createUser({
        name: 'Security Administrator',
        email: adminEmail,
        password: adminPassword,
        is_admin: true,
      });
    }
  }

  seedBaselineVectors(): void {
    if (this.threatVectors.length > 0) return;

    console.log('[store] Seeding initial 12 threat vectors...');
    for (const att of ATTACKS) {
      this.threatVectors.push({
        id: this.nextVectorId++,
        slug: att.slug,
        title: att.title,
        category: VECTOR_CATEGORIES[att.slug] || 'General Cybersecurity',
        card_img: att.card_img || null,
        hero_img: att.hero_img || null,
        desc: att.desc,
        long_title: att.long_title,
        intro: att.intro,
        sections: att.sections,
        external_link: att.external_link,
        source_name: 'VirusGuard Threat Lab',
        last_updated: new Date(),
        is_emerging: false,
      });
    }
  }

  // Users
  findUserByEmail(email: string): User | undefined {
    const normalized = email.trim().toLowerCase();
    return this.users.find((u) => u.email === normalized);
  }

  findUserById(id: number): User | undefined {
    return this.users.find((u) => u.id === id);
  }

  createUser(input: { name: string; email: string; password: string; is_admin?: boolean }): User {
    const user: User = {
      id: this.nextUserId++,
      name: input.name.trim(),
      email: input.email.trim().toLowerCase(),
      password: bcrypt.hashSync(input.password, 10),
      is_admin: Boolean(input.is_admin),
      created_at: new Date(),
    };
    this.users.push(user);
    return user;
  }

  upsertFirebaseUser(input: { name: string; email: string; is_admin: boolean }): User {
    const normalized = input.email.trim().toLowerCase();
    const existing = this.findUserByEmail(normalized);
    if (existing) {
      if (input.name && existing.name !== input.name) {
        existing.name = input.name.trim();
      }
      if (input.is_admin) {
        existing.is_admin = true;
      }
      return existing;
    }
    const user: User = {
      id: this.nextUserId++,
      name: input.name.trim() || normalized,
      email: normalized,
      password: '',
      is_admin: Boolean(input.is_admin),
      created_at: new Date(),
    };
    this.users.push(user);
    return user;
  }

  checkUserPassword(user: User, plainPassword: string): boolean {
    if (!user.password || !plainPassword) return false;
    try {
      return bcrypt.compareSync(plainPassword, user.password);
    } catch {
      return false;
    }
  }

  deleteUserById(id: number): User | null {
    const idx = this.users.findIndex((u) => u.id === id);
    if (idx === -1) return null;
    const [removed] = this.users.splice(idx, 1);
    return removed;
  }

  // Contact Messages
  createContactMessage(input: {
    name: string;
    email: string;
    subject: string;
    message: string;
  }): ContactMessage {
    const msg: ContactMessage = {
      id: this.nextMessageId++,
      name: input.name.trim(),
      email: input.email.trim(),
      subject: input.subject.trim(),
      message: input.message.trim(),
      created_at: new Date(),
    };
    this.contactMessages.push(msg);
    return msg;
  }

  deleteContactMessageById(id: number): ContactMessage | null {
    const idx = this.contactMessages.findIndex((m) => m.id === id);
    if (idx === -1) return null;
    const [removed] = this.contactMessages.splice(idx, 1);
    return removed;
  }

  // Security Advisories
  findAdvisoryByExternalUrl(url: string): SecurityAdvisory | undefined {
    return this.securityAdvisories.find((a) => a.external_url === url);
  }

  createAdvisory(input: Omit<SecurityAdvisory, 'id' | 'created_at'>): SecurityAdvisory {
    const adv: SecurityAdvisory = {
      id: this.nextAdvisoryId++,
      title: input.title.slice(0, 250),
      cve_id: input.cve_id || null,
      severity: input.severity || 'HIGH',
      source: input.source || 'Threat Intelligence Desk',
      author: input.author || 'Security Analyst',
      summary: input.summary || '',
      external_url: input.external_url,
      published_date: input.published_date || new Date(),
      created_at: new Date(),
    };
    this.securityAdvisories.push(adv);
    return adv;
  }

  // Threat Vectors & Updates
  findVectorBySlug(slug: string): ThreatVector | undefined {
    const exact = this.threatVectors.find((v) => v.slug === slug);
    if (exact) return exact;
    const normalized = slug.toLowerCase().replace(/-/g, '_');
    return this.threatVectors.find((v) => v.slug.toLowerCase().replace(/-/g, '_') === normalized);
  }

  findIntelUpdateByUrl(url: string): ThreatIntelUpdate | undefined {
    return this.threatIntelUpdates.find((u) => u.source_url === url);
  }

  createIntelUpdate(input: Omit<ThreatIntelUpdate, 'id' | 'created_at'>): ThreatIntelUpdate {
    const item: ThreatIntelUpdate = {
      id: this.nextIntelUpdateId++,
      vector_slug: input.vector_slug || null,
      title: input.title.slice(0, 250),
      update_type: input.update_type || 'Malware Analysis',
      summary: input.summary || '',
      technical_details: input.technical_details ?? null,
      iocs: input.iocs ?? null,
      cve_id: input.cve_id ?? null,
      source_name: input.source_name || 'Cybersecurity Feed',
      source_url: input.source_url,
      published_date: input.published_date || new Date(),
      created_at: new Date(),
    };
    this.threatIntelUpdates.push(item);
    return item;
  }
}

export const store = new InMemoryStore();

export function paginate<T>(items: T[], page: number, perPage: number): PaginationResult<T> {
  const total = items.length;
  const pages = Math.max(1, Math.ceil(total / perPage));
  const safePage = Math.min(Math.max(1, Number.isFinite(page) ? page : 1), pages);
  const start = (safePage - 1) * perPage;
  const pagedItems = items.slice(start, start + perPage);

  return {
    items: pagedItems,
    total,
    page: safePage,
    per_page: perPage,
    pages,
    has_prev: safePage > 1,
    has_next: safePage < pages,
    prev_num: Math.max(1, safePage - 1),
    next_num: Math.min(pages, safePage + 1),
    iter_pages: () => {
      const result: (number | null)[] = [];
      let last = 0;
      for (let num = 1; num <= pages; num++) {
        if (
          num <= 2 ||
          num > pages - 2 ||
          (num >= safePage - 2 && num <= safePage + 2)
        ) {
          if (last + 1 !== num) {
            result.push(null);
          }
          result.push(num);
          last = num;
        }
      }
      return result;
    },
  };
}
