import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { DEFAULT_CATEGORY_RULES } from './src/constants/defaultRules.ts';
import {
  DEFAULT_CONFIGURED_CATEGORY_RULES,
  isFactoryDefaultCategoryRules,
  normalizeCategoryRules,
  syncDefaultRuleKeywords,
} from './src/constants/categoryRulesStorage.ts';
import {
  DEFAULT_SYSTEM_SETTINGS,
  isFactoryDefaultSystemSettings,
  normalizeSystemSettings,
} from './src/constants/systemSettingsStorage.ts';
import {
  FACTORY_SANGASANGA_BRANDING,
  isFactorySangaSangaBranding,
  normalizeBrandingConfig,
} from './src/constants/brandingStorage.ts';
import type {
  AuditLogEntry,
  AuthUser,
  CategoryRule,
  LabBrandingConfig,
  LabExamRecord,
  LabLicenseStatus,
  LabLicenseTier,
  LabSystemSettings,
  StandardChangeLog,
  UserRole,
} from './src/types/lab.ts';
import { evaluateExamWaitTime } from './src/utils/labAnalytics.ts';
import firebaseConfig from './firebase-applet-config.json' with { type: 'json' };

interface LabLicenseRecord {
  tier: LabLicenseTier;
  licensedTo: string;
  activatedAt: string | null;
  expiresAt: string | null;
  licenseCodeMasked: string | null;
  maxFacilities: number;
}

interface LabSecurityState {
  settingsPasswordHash?: string;
  licenseHmacKey?: string;
}

interface LabDatabase {
  version: number;
  users: AuthUser[];
  rules: CategoryRule[];
  records: LabExamRecord[];
  standardHistory: StandardChangeLog[];
  auditLogs: AuditLogEntry[];
  systemSettings: LabSystemSettings;
  branding?: LabBrandingConfig;
  license?: LabLicenseRecord;
  security?: LabSecurityState;
}

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(process.cwd(), '.data');
const DB_PATH = path.resolve(DATA_DIR, 'lab_db.json');
const SETTINGS_CONFIG_PATH = path.resolve(process.cwd(), 'src', 'constants', 'systemSettingsConfig.json');
const RULES_CONFIG_PATH = path.resolve(process.cwd(), 'src', 'constants', 'categoryRulesConfig.json');

function loadConfiguredCategoryRules(): CategoryRule[] {
  try {
    if (fs.existsSync(RULES_CONFIG_PATH)) {
      const raw = fs.readFileSync(RULES_CONFIG_PATH, 'utf8');
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        return normalizeCategoryRules(parsed, DEFAULT_CONFIGURED_CATEGORY_RULES);
      }
    }
  } catch {
    // Fallback to bundled defaults
  }
  return DEFAULT_CONFIGURED_CATEGORY_RULES.map((r) => ({
    ...r,
    keywords: [...(r.keywords || [])],
    excludeKeywords: [...(r.excludeKeywords || [])],
    notes: r.notes || `Standar pelayanan ${r.reportName} maksimal ${r.standardMinutes} menit`,
  }));
}

function persistCategoryRulesConfig(rules: CategoryRule[]): void {
  try {
    fs.mkdirSync(path.dirname(RULES_CONFIG_PATH), { recursive: true });
    fs.writeFileSync(RULES_CONFIG_PATH, JSON.stringify(rules, null, 2) + '\n', 'utf8');
  } catch {
    // Ignore if filesystem outside .data is read-only in production container
  }
}

function loadConfiguredSystemSettings(): LabSystemSettings {
  try {
    if (fs.existsSync(SETTINGS_CONFIG_PATH)) {
      const raw = fs.readFileSync(SETTINGS_CONFIG_PATH, 'utf8');
      const parsed = JSON.parse(raw) as Partial<LabSystemSettings>;
      return normalizeSystemSettings(parsed, DEFAULT_SYSTEM_SETTINGS);
    }
  } catch {
    // Fallback to bundled defaults
  }
  return { ...DEFAULT_SYSTEM_SETTINGS };
}

function persistSystemSettingsConfig(settings: LabSystemSettings): void {
  try {
    fs.mkdirSync(path.dirname(SETTINGS_CONFIG_PATH), { recursive: true });
    fs.writeFileSync(SETTINGS_CONFIG_PATH, JSON.stringify(settings, null, 2) + '\n', 'utf8');
  } catch {
    // Ignore if filesystem outside .data is read-only in production container
  }
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function createDefaultOperators(): AuthUser[] {
  const now = new Date().toISOString();
  return [
    {
      id: 'op-admin-default',
      username: 'andi_budiman',
      fullName: 'Andi Budiman, Amd.AK',
      role: 'admin',
      active: true,
      createdAt: now,
    },
    {
      id: 'op-atlm-default',
      username: 'petugas_atlm',
      fullName: 'Petugas ATLM Sanga-Sanga',
      role: 'atlm',
      active: true,
      createdAt: now,
    },
  ];
}

function createDefaultLicense(institutionName: string): LabLicenseRecord {
  return {
    tier: 'trial',
    licensedTo: institutionName || FACTORY_SANGASANGA_BRANDING.institutionName,
    activatedAt: null,
    expiresAt: null,
    licenseCodeMasked: null,
    maxFacilities: 1,
  };
}

function createDefaultDatabase(): LabDatabase {
  const rules: CategoryRule[] = loadConfiguredCategoryRules().map((r) => ({
    ...r,
    notes: r.notes || `Standar pelayanan ${r.reportName} maksimal ${r.standardMinutes} menit`,
  }));
  const branding = { ...FACTORY_SANGASANGA_BRANDING };

  return {
    version: 1,
    users: createDefaultOperators(),
    rules,
    records: [],
    standardHistory: [],
    auditLogs: [
      {
        id: crypto.randomUUID(),
        action: 'CREATE',
        entityType: 'system',
        entityId: 'init',
        summary: 'Inisialisasi database operasional Rekapitulasi Waktu Tunggu Laboratorium',
        actorUsername: 'sistem',
        actorRole: 'admin',
        timestamp: new Date().toISOString(),
      },
    ],
    systemSettings: loadConfiguredSystemSettings(),
    branding,
    license: createDefaultLicense(branding.institutionName),
    security: {
      licenseHmacKey: crypto.randomBytes(32).toString('hex'),
    },
  };
}

function sanitizeUsers(rawUsers: unknown): AuthUser[] {
  if (!Array.isArray(rawUsers) || rawUsers.length === 0) {
    return createDefaultOperators();
  }
  const cleaned = rawUsers
    .filter((u): u is Record<string, unknown> => Boolean(u && typeof u === 'object'))
    .map((u) => ({
      id: String(u.id || crypto.randomUUID()),
      username: String(u.username || 'operator'),
      fullName: String(u.fullName || 'Petugas Laboratorium'),
      role: (u.role === 'admin' ? 'admin' : 'atlm') as UserRole,
      active: typeof u.active === 'boolean' ? u.active : true,
      createdAt: String(u.createdAt || new Date().toISOString()),
    }));
  const hasActiveAdmin = cleaned.some((u) => u.role === 'admin' && u.active);
  if (!hasActiveAdmin) {
    return createDefaultOperators();
  }
  return cleaned;
}

function isBogusUndatedSummaryRecord(rec: Partial<LabExamRecord> | null | undefined): boolean {
  if (!rec) return false;
  if (rec.sumberInput === 'manual') return false;
  const catId = String(rec.kategoriId || '').trim();
  const std = Number(rec.standarMenitSnapshot ?? 0);
  const jamMulai = String(rec.jamMulai || '').trim();
  const jamSelesai = String(rec.jamSelesai || '').trim();
  const ruangan = String(rec.ruangan || '-').trim() || '-';
  return (
    catId === 'lainnya' &&
    std === 0 &&
    jamMulai === '' &&
    jamSelesai === '' &&
    rec.durasiMenit !== null &&
    rec.durasiMenit !== undefined &&
    ruangan === '-'
  );
}

function buildRecordContentKey(rec: Partial<LabExamRecord>): string {
  const tanggal = String(rec.tanggal || '').trim();
  const kategoriId = String(rec.kategoriId || 'lainnya').trim();
  const jamMulai = String(rec.jamMulai || '').trim();
  const jamSelesai = String(rec.jamSelesai || '').trim();
  const durasi =
    typeof rec.durasiMenit === 'number' && !Number.isNaN(rec.durasiMenit)
      ? String(Math.round(rec.durasiMenit * 100) / 100)
      : 'null';
  const ruangan = String(rec.ruangan || '-').trim() || '-';
  return `${tanggal}|${kategoriId}|${jamMulai}|${jamSelesai}|${durasi}|${ruangan}`;
}

function findIntegrityIssues(records: LabExamRecord[], monthFilter = '') {
  const target = monthFilter
    ? records.filter((r) => r.tanggal.startsWith(monthFilter))
    : records;

  const bogusRecords: LabExamRecord[] = [];
  const sigGroups = new Map<string, LabExamRecord[]>();
  const noSigContentGroups = new Map<string, LabExamRecord[]>();

  // Sort deterministically by kodePemeriksaan asc, createdAt asc so primary kept record is predictable
  const ordered = [...target].sort((a, b) => {
    const codeCmp = a.kodePemeriksaan.localeCompare(b.kodePemeriksaan);
    if (codeCmp !== 0) return codeCmp;
    return String(a.createdAt || '').localeCompare(String(b.createdAt || ''));
  });

  for (const rec of ordered) {
    if (isBogusUndatedSummaryRecord(rec)) {
      bogusRecords.push(rec);
      continue;
    }
    if (rec.sourceSignature && rec.sourceSignature.trim()) {
      const sig = rec.sourceSignature.trim();
      const arr = sigGroups.get(sig) || [];
      arr.push(rec);
      sigGroups.set(sig, arr);
    } else {
      const key = `${buildRecordContentKey(rec)}|${String(rec.keterangan || '').trim().toLowerCase()}`;
      const arr = noSigContentGroups.get(key) || [];
      arr.push(rec);
      noSigContentGroups.set(key, arr);
    }
  }

  const duplicateIds = new Set<string>();
  const duplicateSamples: Array<{ reason: string; kept: LabExamRecord; duplicates: LabExamRecord[] }> = [];

  for (const [, group] of sigGroups) {
    if (group.length > 1) {
      const [kept, ...dups] = group;
      for (const d of dups) duplicateIds.add(d.id);
      duplicateSamples.push({ reason: 'Sidik jari sumber identik', kept, duplicates: dups });
    }
  }

  for (const [, group] of noSigContentGroups) {
    if (group.length > 1) {
      const [kept, ...dups] = group;
      for (const d of dups) duplicateIds.add(d.id);
      duplicateSamples.push({ reason: 'Isi transaksi identik (tanpa sidik jari)', kept, duplicates: dups });
    }
  }

  return {
    totalScanned: target.length,
    bogusRecords,
    duplicateIds: Array.from(duplicateIds),
    duplicateGroupCount: duplicateSamples.length,
    duplicateSamples: duplicateSamples.slice(0, 25),
  };
}

function loadDatabase(): LabDatabase {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_PATH)) {
    const db = createDefaultDatabase();
    saveDatabase(db);
    return db;
  }
  try {
    const raw = fs.readFileSync(DB_PATH, 'utf8');
    const parsed = JSON.parse(raw) as LabDatabase;
    const users = sanitizeUsers(parsed.users);
    const rawRecords = Array.isArray(parsed.records) ? parsed.records : [];
    const nonSimRecords = rawRecords.filter((r) => r && r.sumberInput !== 'simulasi');
    const realRecords = nonSimRecords.filter((r) => !isBogusUndatedSummaryRecord(r));
    const purgedBogusOnLoad = nonSimRecords.length - realRecords.length;
    const configuredSettings = loadConfiguredSystemSettings();
    const parsedSettings = parsed.systemSettings
      ? normalizeSystemSettings(parsed.systemSettings, configuredSettings)
      : configuredSettings;
    const effectiveSettings =
      isFactoryDefaultSystemSettings(parsedSettings) && !isFactoryDefaultSystemSettings(configuredSettings)
        ? configuredSettings
        : parsedSettings;

    const configuredRules = loadConfiguredCategoryRules();
    const rawRules =
      Array.isArray(parsed.rules) && parsed.rules.length > 0
        ? syncDefaultRuleKeywords(parsed.rules)
        : configuredRules;
    const effectiveRules =
      isFactoryDefaultCategoryRules(rawRules) && !isFactoryDefaultCategoryRules(configuredRules)
        ? configuredRules
        : rawRules;
    if (!isFactoryDefaultCategoryRules(effectiveRules)) {
      persistCategoryRulesConfig(effectiveRules);
    }

    const auditLogs = Array.isArray(parsed.auditLogs) ? [...parsed.auditLogs] : [];
    if (purgedBogusOnLoad > 0) {
      auditLogs.unshift({
        id: crypto.randomUUID(),
        action: 'DELETE',
        entityType: 'record',
        entityId: 'auto_cleanup_bogus_summary',
        summary: `Pembersihan otomatis ${purgedBogusOnLoad} baris rekap/ringkasan tanpa tanggal & jam yang terimpor keliru`,
        actorUsername: 'sistem',
        actorRole: 'admin',
        timestamp: new Date().toISOString(),
      });
    }

    const branding = normalizeBrandingConfig(parsed.branding, FACTORY_SANGASANGA_BRANDING);
    const parsedLicense = parsed.license;
    const license: LabLicenseRecord =
      parsedLicense && typeof parsedLicense === 'object'
        ? {
            tier:
              parsedLicense.tier === 'trial_pro' ||
              parsedLicense.tier === 'pro_faskes' ||
              parsedLicense.tier === 'enterprise_dinkes'
                ? parsedLicense.tier
                : 'trial',
            licensedTo: String(parsedLicense.licensedTo || branding.institutionName),
            activatedAt: parsedLicense.activatedAt ? String(parsedLicense.activatedAt) : null,
            expiresAt: parsedLicense.expiresAt ? String(parsedLicense.expiresAt) : null,
            licenseCodeMasked: parsedLicense.licenseCodeMasked
              ? String(parsedLicense.licenseCodeMasked)
              : null,
            maxFacilities: Number(parsedLicense.maxFacilities || 1),
          }
        : createDefaultLicense(branding.institutionName);

    const security: LabSecurityState = {
      settingsPasswordHash:
        typeof parsed.security?.settingsPasswordHash === 'string' &&
        parsed.security.settingsPasswordHash.startsWith('scrypt:')
          ? parsed.security.settingsPasswordHash
          : undefined,
      licenseHmacKey:
        typeof parsed.security?.licenseHmacKey === 'string' &&
        parsed.security.licenseHmacKey.length >= 32
          ? parsed.security.licenseHmacKey
          : crypto.randomBytes(32).toString('hex'),
    };

    const db: LabDatabase = {
      version: parsed.version || 1,
      users,
      rules: effectiveRules,
      records: realRecords,
      standardHistory: Array.isArray(parsed.standardHistory) ? parsed.standardHistory : [],
      auditLogs: auditLogs.slice(0, 1000),
      systemSettings: effectiveSettings,
      branding,
      license,
      security,
    };
    saveDatabase(db);
    return db;
  } catch {
    const db = createDefaultDatabase();
    saveDatabase(db);
    return db;
  }
}

function saveDatabase(db: LabDatabase): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmpPath = path.resolve(DATA_DIR, `lab_db.${process.pid}.tmp`);
  fs.writeFileSync(tmpPath, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmpPath, DB_PATH);
}

let dbState: LabDatabase = loadDatabase();

// Cold-start & cross-instance Firestore REST hydration (for Cloud Run scale-to-zero & PERMATA LAB sync)
let cloudHydrationPromise: Promise<void> | null = null;
let lastCloudCheckAt = 0;
let lastAppliedCloudUpdatedAtMs = 0;
let lastLocalRecordsMutationAt = 0;
let lastLocalRulesMutationAt = 0;
let lastLocalSettingsMutationAt = 0;

function decodeFirestoreValue(val: unknown): unknown {
  if (!val || typeof val !== 'object') return null;
  const v = val as Record<string, unknown>;
  if ('nullValue' in v) return null;
  if ('stringValue' in v) return String(v.stringValue ?? '');
  if ('booleanValue' in v) return Boolean(v.booleanValue);
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('timestampValue' in v) return String(v.timestampValue ?? '');
  if ('arrayValue' in v) {
    const arr = v.arrayValue as { values?: unknown[] } | undefined;
    return Array.isArray(arr?.values) ? arr.values.map(decodeFirestoreValue) : [];
  }
  if ('mapValue' in v) {
    const map = v.mapValue as { fields?: Record<string, unknown> } | undefined;
    const out: Record<string, unknown> = {};
    if (map?.fields && typeof map.fields === 'object') {
      for (const [k, fv] of Object.entries(map.fields)) {
        out[k] = decodeFirestoreValue(fv);
      }
    }
    return out;
  }
  return null;
}

async function fetchFirestorePortalDoc(docId: string): Promise<Record<string, unknown> | null> {
  const projectId = firebaseConfig?.projectId;
  const databaseId = firebaseConfig?.firestoreDatabaseId || '(default)';
  const apiKey = firebaseConfig?.apiKey;
  if (!projectId || !apiKey) return null;

  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    projectId
  )}/databases/${encodeURIComponent(databaseId)}/documents/institution_portal/${encodeURIComponent(
    docId
  )}?key=${encodeURIComponent(apiKey)}`;

  try {
    const resp = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(8000),
    });
    if (!resp.ok) return null;
    const json = (await resp.json()) as { fields?: Record<string, unknown> };
    if (!json?.fields || typeof json.fields !== 'object') return null;
    const decoded: Record<string, unknown> = {};
    for (const [k, fv] of Object.entries(json.fields)) {
      decoded[k] = decodeFirestoreValue(fv);
    }
    return decoded;
  } catch {
    return null;
  }
}

async function runCloudHydration(forceCheck = false): Promise<void> {
  if (dbState.branding && !isFactorySangaSangaBranding(dbState.branding)) {
    return;
  }
  const now = Date.now();
  if (!forceCheck && lastCloudCheckAt > 0 && now - lastCloudCheckAt < 15000) {
    return;
  }
  lastCloudCheckAt = now;

  const meta = await fetchFirestorePortalDoc('sangasanga_meta');
  if (!meta) return;

  const metaUpdatedAtMs = Number(meta.updatedAtMs || 0);
  const metaTotalRecords = Number(meta.totalRecords || 0);
  const chunkIds = Array.isArray(meta.chunkIds)
    ? meta.chunkIds.map(String).filter((id) => /^sangasanga_chunk_[0-9]+$/.test(id))
    : [];

  let changed = false;

  // Hydrate custom category rules if current rules are factory default or cloud snapshot is newer
  if (Array.isArray(meta.rules) && meta.rules.length > 0) {
    const normalizedCloudRules = normalizeCategoryRules(meta.rules, dbState.rules);
    const shouldApplyRules =
      (isFactoryDefaultCategoryRules(dbState.rules) &&
        !isFactoryDefaultCategoryRules(normalizedCloudRules)) ||
      (metaUpdatedAtMs > lastAppliedCloudUpdatedAtMs &&
        metaUpdatedAtMs >= lastLocalRulesMutationAt &&
        (!isFactoryDefaultCategoryRules(normalizedCloudRules) ||
          isFactoryDefaultCategoryRules(dbState.rules)));

    if (shouldApplyRules) {
      dbState.rules = normalizedCloudRules;
      if (!isFactoryDefaultCategoryRules(normalizedCloudRules)) {
        persistCategoryRulesConfig(normalizedCloudRules);
      }
      changed = true;
    }
  }

  // Hydrate custom systemSettings if current settings are factory default or cloud snapshot is newer
  if (meta.systemSettings && typeof meta.systemSettings === 'object') {
    const normalizedCloudSettings = normalizeSystemSettings(
      meta.systemSettings as Partial<LabSystemSettings>,
      dbState.systemSettings
    );
    const shouldApplySettings =
      (isFactoryDefaultSystemSettings(dbState.systemSettings) &&
        !isFactoryDefaultSystemSettings(normalizedCloudSettings)) ||
      (metaUpdatedAtMs > lastAppliedCloudUpdatedAtMs &&
        metaUpdatedAtMs >= lastLocalSettingsMutationAt &&
        !isFactoryDefaultSystemSettings(normalizedCloudSettings));

    if (shouldApplySettings) {
      dbState.systemSettings = normalizedCloudSettings;
      persistSystemSettingsConfig(normalizedCloudSettings);
      changed = true;
    }
  }

  // Hydrate records on cold start or when cloud mirror is newer than local container state
  const shouldApplyRecords =
    (dbState.records.length === 0 && metaTotalRecords > 0 && lastLocalRecordsMutationAt === 0) ||
    (metaUpdatedAtMs > lastAppliedCloudUpdatedAtMs && metaUpdatedAtMs >= lastLocalRecordsMutationAt);

  if (shouldApplyRecords) {
    if (chunkIds.length === 0 && metaTotalRecords === 0) {
      if (dbState.records.length > 0) {
        dbState.records = [];
        changed = true;
      }
    } else if (chunkIds.length > 0) {
      const chunkDocs = await Promise.all(chunkIds.map((id) => fetchFirestorePortalDoc(id)));
      if (chunkDocs.every((d) => d !== null)) {
        const restored: LabExamRecord[] = [];
        const seenIds = new Set<string>();
        for (const docData of chunkDocs) {
          if (!docData || !Array.isArray(docData.records)) continue;
          for (const raw of docData.records) {
            if (!raw || typeof raw !== 'object') continue;
            const item = raw as Record<string, unknown>;
            const id = String(item.id || '').trim();
            const tanggal = String(item.tanggal || '').trim();
            if (!id || seenIds.has(id) || !/^\d{4}-\d{2}-\d{2}$/.test(tanggal)) continue;
            const recCandidate: LabExamRecord = {
              id,
              kodePemeriksaan: String(item.kodePemeriksaan || 'LAB-0000'),
              tanggal,
              kategoriId: String(item.kategoriId || 'lainnya'),
              kategoriNama: String(item.kategoriNama || 'Pemeriksaan Lainnya'),
              jamMulai: String(item.jamMulai || ''),
              jamSelesai: String(item.jamSelesai || ''),
              durasiMenit: typeof item.durasiMenit === 'number' ? item.durasiMenit : null,
              standarMenitSnapshot: Number(item.standarMenitSnapshot ?? 0),
              status:
                item.status === 'MEMENUHI STANDAR' ||
                item.status === 'TIDAK MEMENUHI STANDAR' ||
                item.status === 'DATA TIDAK LENGKAP'
                  ? item.status
                  : 'DATA TIDAK LENGKAP',
              ruangan: String(item.ruangan || '-'),
              keterangan: '',
              sumberInput: item.sumberInput === 'manual' ? 'manual' : 'excel_import',
              sourceSignature: item.sourceSignature ? String(item.sourceSignature).trim() || undefined : undefined,
              createdBy: 'cloud_portal',
              createdAt: String(item.createdAt || new Date().toISOString()),
            };
            if (isBogusUndatedSummaryRecord(recCandidate)) continue;
            seenIds.add(id);
            restored.push(recCandidate);
          }
        }
        dbState.records = restored;
        changed = true;
      }
    }
  }

  if (metaUpdatedAtMs > lastAppliedCloudUpdatedAtMs) {
    lastAppliedCloudUpdatedAtMs = metaUpdatedAtMs;
  }

  if (changed) {
    saveDatabase(dbState);
  }
}

async function hydrateServerFromCloud(forceCheck = false): Promise<void> {
  if (cloudHydrationPromise) {
    await cloudHydrationPromise;
    return;
  }
  cloudHydrationPromise = runCloudHydration(forceCheck)
    .catch((err) => {
      console.warn('Cloud cold-start hydration skipped:', err);
    })
    .finally(() => {
      cloudHydrationPromise = null;
    });
  await cloudHydrationPromise;
}

function appendAuditLog(
  action: AuditLogEntry['action'],
  entityType: AuditLogEntry['entityType'],
  entityId: string,
  summary: string,
  actorUsername: string,
  actorRole: UserRole
) {
  dbState.auditLogs.unshift({
    id: crypto.randomUUID(),
    action,
    entityType,
    entityId,
    summary,
    actorUsername,
    actorRole,
    timestamp: new Date().toISOString(),
  });
  if (dbState.auditLogs.length > 1000) {
    dbState.auditLogs = dbState.auditLogs.slice(0, 1000);
  }
}

interface OperatorRequest extends Request {
  activeOperator?: AuthUser;
}

function resolveOperator(req: OperatorRequest, _res: Response, next: NextFunction) {
  const opId = String(req.headers['x-operator-id'] || '').trim();
  const matched =
    (opId && dbState.users.find((u) => u.id === opId && u.active)) ||
    dbState.users.find((u) => u.role === 'admin' && u.active) ||
    dbState.users.find((u) => u.active) ||
    createDefaultOperators()[0];

  req.activeOperator = matched;
  next();
}

function requireAdminRole(req: OperatorRequest, res: Response, next: NextFunction) {
  if (!req.activeOperator || req.activeOperator.role !== 'admin') {
    res.status(403).json({
      error: 'Akses terbatas: Ubah profil operator aktif ke Administrator untuk mengubah pengaturan ini.',
    });
    return;
  }
  next();
}

async function startServer() {
  void hydrateServerFromCloud(true);

  const app = express();
  app.use(express.json({ limit: '10mb' }));

  // Allow cross-origin read access from sibling portal apps (e.g. PERMATA LAB on Vercel)
  app.use('/api', (req, res, next) => {
    if (
      (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') &&
      (req.path === '/health' || req.path === '/bootstrap' || req.path === '/records')
    ) {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Operator-Id');
      res.setHeader('Access-Control-Max-Age', '86400');
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
    }
    next();
  });

  app.use('/api', resolveOperator);

  function hashSettingsPassword(plain: string): string {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(plain, salt, 64).toString('hex');
    return `scrypt:${salt}:${derived}`;
  }

  function verifyScryptPassword(plain: string, stored: string): boolean {
    const parts = stored.split(':');
    if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
    const [, salt, hashHex] = parts;
    if (!salt || !hashHex) return false;
    try {
      const expected = Buffer.from(hashHex, 'hex');
      const actual = crypto.scryptSync(plain, salt, 64);
      return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
    } catch {
      return false;
    }
  }

  function isSettingsPasswordEnvLocked(): boolean {
    const envPass = process.env.SETTINGS_PASSWORD?.trim();
    return Boolean(envPass && envPass !== 'MY_SETTINGS_PASSWORD');
  }

  function verifySettingsPassword(submitted: string): boolean {
    if (isSettingsPasswordEnvLocked()) {
      const expectedBuf = Buffer.from(process.env.SETTINGS_PASSWORD!.trim(), 'utf8');
      const submittedBuf = Buffer.from(submitted, 'utf8');
      return (
        expectedBuf.length === submittedBuf.length &&
        crypto.timingSafeEqual(expectedBuf, submittedBuf)
      );
    }
    if (dbState.security?.settingsPasswordHash) {
      return verifyScryptPassword(submitted, dbState.security.settingsPasswordHash);
    }
    const fallbackPass = 'labpermata2026';
    const expectedBuf = Buffer.from(fallbackPass, 'utf8');
    const submittedBuf = Buffer.from(submitted, 'utf8');
    return (
      expectedBuf.length === submittedBuf.length &&
      crypto.timingSafeEqual(expectedBuf, submittedBuf)
    );
  }

  function getPublicLicenseStatus(): LabLicenseStatus {
    const lic = dbState.license || createDefaultLicense(dbState.branding?.institutionName || '');
    const nowMs = Date.now();
    let effectiveTier: LabLicenseTier = lic.tier;
    if (lic.tier === 'trial_pro' && lic.expiresAt) {
      const expMs = new Date(lic.expiresAt).getTime();
      if (!Number.isNaN(expMs) && expMs < nowMs) {
        effectiveTier = 'trial';
      }
    }
    return {
      tier: effectiveTier,
      licensedTo: lic.licensedTo || dbState.branding?.institutionName || FACTORY_SANGASANGA_BRANDING.institutionName,
      activatedAt: lic.activatedAt,
      expiresAt: lic.expiresAt,
      licenseCodeMasked: lic.licenseCodeMasked,
      maxFacilities: lic.maxFacilities,
      hasCustomSettingsPassword: Boolean(dbState.security?.settingsPasswordHash) || isSettingsPasswordEnvLocked(),
    };
  }

  function getLicenseSigningSecret(): string {
    const envSecret = process.env.LICENSE_SIGNING_SECRET?.trim();
    if (envSecret && envSecret !== 'MY_LICENSE_SIGNING_SECRET') {
      return envSecret;
    }
    if (!dbState.security) dbState.security = {};
    if (!dbState.security.licenseHmacKey) {
      dbState.security.licenseHmacKey = crypto.randomBytes(32).toString('hex');
      saveDatabase(dbState);
    }
    return dbState.security.licenseHmacKey;
  }

  app.get('/api/health', (_req, res) => {
    const brandName = dbState.branding?.institutionName || FACTORY_SANGASANGA_BRANDING.institutionName;
    res.json({ ok: true, service: `${brandName} Lab Wait Time API` });
  });

  app.post('/api/settings/unlock', (req, res) => {
    const submitted = String(req.body?.password || '');
    if (!verifySettingsPassword(submitted)) {
      res.status(401).json({ error: 'Password pengaturan tidak sesuai. Silakan coba lagi.' });
      return;
    }
    res.json({ unlocked: true });
  });

  app.post('/api/settings/change-password', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    if (isSettingsPasswordEnvLocked()) {
      res.status(400).json({
        error: 'Password dikelola melalui environment variable SETTINGS_PASSWORD di server.',
      });
      return;
    }
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');
    if (!verifySettingsPassword(currentPassword)) {
      res.status(401).json({ error: 'Password saat ini tidak sesuai.' });
      return;
    }
    if (newPassword.trim().length < 6 || newPassword.length > 128) {
      res.status(400).json({ error: 'Password baru minimal 6 karakter.' });
      return;
    }
    if (!dbState.security) dbState.security = {};
    dbState.security.settingsPasswordHash = hashSettingsPassword(newPassword);
    appendAuditLog(
      'AUTH',
      'system',
      'settings_password',
      'Password menu Pengaturan diperbarui oleh Administrator',
      actor.username,
      actor.role
    );
    saveDatabase(dbState);
    res.json({ ok: true, hasCustomSettingsPassword: true });
  });

  app.get('/api/bootstrap', async (_req, res) => {
    await hydrateServerFromCloud(dbState.records.length === 0);
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      records: dbState.records,
      rules: dbState.rules,
      standardHistory: dbState.standardHistory,
      auditLogs: dbState.auditLogs.slice(0, 250),
      systemSettings: dbState.systemSettings,
      branding: dbState.branding || FACTORY_SANGASANGA_BRANDING,
      license: getPublicLicenseStatus(),
      users: dbState.users,
    });
  });

  app.get('/api/records', async (_req, res) => {
    await hydrateServerFromCloud(dbState.records.length === 0);
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      records: dbState.records,
      totalRecords: dbState.records.length,
      rules: dbState.rules,
      systemSettings: dbState.systemSettings,
    });
  });

  app.post('/api/records', (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const kodePemeriksaan = String(req.body?.kodePemeriksaan || '').trim().toUpperCase();
    const tanggal = String(req.body?.tanggal || '').trim();
    const kategoriId = String(req.body?.kategoriId || '').trim();
    const jamMulai = String(req.body?.jamMulai || '').trim();
    const jamSelesai = String(req.body?.jamSelesai || '').trim();
    const ruangan = String(req.body?.ruangan || '-').trim() || '-';
    const keterangan = String(req.body?.keterangan || '').trim();

    if (!kodePemeriksaan || kodePemeriksaan.length < 2) {
      res.status(400).json({ error: 'Nomor registrasi atau kode pemeriksaan wajib diisi.' });
      return;
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(tanggal)) {
      res.status(400).json({ error: 'Tanggal pemeriksaan wajib berformat YYYY-MM-DD.' });
      return;
    }

    const duplicate = dbState.records.find(
      (r) => r.kodePemeriksaan.toUpperCase() === kodePemeriksaan
    );
    if (duplicate) {
      res.status(409).json({
        error: `Data ganda ditolak: Kode pemeriksaan ${kodePemeriksaan} sudah terdaftar pada tanggal ${duplicate.tanggal}.`,
      });
      return;
    }

    const rule = dbState.rules.find((r) => r.id === kategoriId);
    if (!rule) {
      res.status(400).json({ error: 'Jenis pemeriksaan tidak ditemukan pada daftar standar.' });
      return;
    }

    const evalRes = evaluateExamWaitTime(jamMulai, jamSelesai, rule.standardMinutes);
    if (!evalRes.valid) {
      res.status(400).json({ error: evalRes.error || 'Validasi waktu tunggu gagal.' });
      return;
    }

    const newRecord: LabExamRecord = {
      id: crypto.randomUUID(),
      kodePemeriksaan,
      tanggal,
      kategoriId: rule.id,
      kategoriNama: rule.reportName,
      jamMulai,
      jamSelesai,
      durasiMenit: evalRes.durasiMenit,
      standarMenitSnapshot: rule.standardMinutes,
      status: evalRes.status,
      ruangan,
      keterangan,
      sumberInput: 'manual',
      createdBy: actor.username,
      createdAt: new Date().toISOString(),
    };

    dbState.records.unshift(newRecord);
    lastLocalRecordsMutationAt = Date.now();
    appendAuditLog(
      'CREATE',
      'record',
      newRecord.id,
      `Tambah pemeriksaan ${newRecord.kodePemeriksaan} (${newRecord.kategoriNama}, ${newRecord.status})`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);

    res.status(201).json({ record: newRecord });
  });

  app.post('/api/records/bulk-import', (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const mode = req.body?.mode === 'replace' ? 'replace' : 'append';
    const incoming = Array.isArray(req.body?.records) ? req.body.records : [];
    if (incoming.length === 0) {
      res.status(400).json({ error: 'Tidak ada data pemeriksaan untuk diimpor.' });
      return;
    }

    const baseRecords = mode === 'replace' ? [] : dbState.records;
    const existingCodes = new Set(baseRecords.map((r) => r.kodePemeriksaan.toUpperCase()));
    const existingSignatures = new Set(
      baseRecords.map((r) => r.sourceSignature).filter((s): s is string => Boolean(s))
    );
    const existingNoSigContentPool = new Map<string, number>();
    const existingAllContentPool = new Map<string, number>();
    for (const r of baseRecords) {
      const ck = buildRecordContentKey(r);
      existingAllContentPool.set(ck, (existingAllContentPool.get(ck) || 0) + 1);
      if (!r.sourceSignature) {
        existingNoSigContentPool.set(ck, (existingNoSigContentPool.get(ck) || 0) + 1);
      }
    }

    // Track highest sequential number per YYMM prefix so multi-month / multi-year appends never collide
    const maxSeqByPrefix = new Map<string, number>();
    for (const rec of baseRecords) {
      const m = rec.kodePemeriksaan.toUpperCase().match(/^LAB-(\d{4})-(\d+)$/);
      if (m) {
        const prefix = m[1];
        const seq = Number(m[2]);
        if (seq > (maxSeqByPrefix.get(prefix) || 0)) {
          maxSeqByPrefix.set(prefix, seq);
        }
      }
    }

    const allocateNextCode = (tanggal: string): string => {
      const yy = tanggal.slice(2, 4);
      const mm = tanggal.slice(5, 7);
      const prefix = `${yy}${mm}`;
      let seq = (maxSeqByPrefix.get(prefix) || 0) + 1;
      let candidate = `LAB-${prefix}-${String(seq).padStart(4, '0')}`;
      while (existingCodes.has(candidate)) {
        seq++;
        candidate = `LAB-${prefix}-${String(seq).padStart(4, '0')}`;
      }
      maxSeqByPrefix.set(prefix, seq);
      return candidate;
    };

    const existingIds = new Set(baseRecords.map((r) => r.id));
    const preserveMetadata = req.body?.preserveMetadata === true;
    const rulesById = new Map(dbState.rules.map((r) => [r.id, r]));
    const inserted: LabExamRecord[] = [];
    let skippedDuplicates = 0;

    for (const raw of incoming) {
      const tanggal = String(raw?.tanggal || '').trim();
      if (!/^\d{4}-\d{2}-\d{2}$/.test(tanggal)) continue;
      if (isBogusUndatedSummaryRecord(raw)) {
        skippedDuplicates++;
        continue;
      }

      const explicitId = typeof raw?.id === 'string' ? raw.id.trim() : '';
      if (mode === 'append' && explicitId && existingIds.has(explicitId)) {
        skippedDuplicates++;
        continue;
      }

      const sourceSignature = raw?.sourceSignature ? String(raw.sourceSignature).trim() : '';
      if (mode === 'append' && sourceSignature && existingSignatures.has(sourceSignature)) {
        skippedDuplicates++;
        continue;
      }

      const explicitKode = String(raw?.kodePemeriksaan || '').trim().toUpperCase();
      if (mode === 'append' && explicitKode && existingCodes.has(explicitKode)) {
        skippedDuplicates++;
        continue;
      }

      const kategoriId = String(raw?.kategoriId || '').trim();
      const matchedRule = kategoriId && kategoriId !== 'lainnya' ? rulesById.get(kategoriId) : undefined;
      const resolvedCategoryId = matchedRule ? matchedRule.id : 'lainnya';
      const resolvedCategoryName = matchedRule
        ? matchedRule.reportName
        : String(raw?.kategoriNama || 'Pemeriksaan Lainnya / Belum Terkategori').trim();

      const jamMulai = String(raw?.jamMulai || '').trim();
      const jamSelesai = String(raw?.jamSelesai || '').trim();
      const ruangan = String(raw?.ruangan || '-').trim() || '-';
      const keterangan = String(raw?.keterangan || 'Impor batch Excel').trim();

      const standarSnapshot =
        typeof raw?.standarMenitSnapshot === 'number' && raw.standarMenitSnapshot >= 0
          ? raw.standarMenitSnapshot
          : matchedRule?.standardMinutes ?? 0;

      const rawStatus = String(raw?.status || '').trim();
      const hasPrecomputedStatus =
        rawStatus === 'MEMENUHI STANDAR' ||
        rawStatus === 'TIDAK MEMENUHI STANDAR' ||
        rawStatus === 'DATA TIDAK LENGKAP';
      const hasPrecomputedDuration =
        typeof raw?.durasiMenit === 'number' && !Number.isNaN(raw.durasiMenit) && raw.durasiMenit >= 0;

      let durasiMenit: number | null = null;
      let status: LabExamRecord['status'] = 'DATA TIDAK LENGKAP';

      if (hasPrecomputedStatus) {
        status = rawStatus as LabExamRecord['status'];
        durasiMenit = hasPrecomputedDuration ? Math.round(raw.durasiMenit * 100) / 100 : null;
      } else {
        const evalRes = evaluateExamWaitTime(jamMulai, jamSelesai, standarSnapshot || 60);
        if (!evalRes.valid) {
          durasiMenit = null;
          status = 'DATA TIDAK LENGKAP';
        } else {
          durasiMenit = evalRes.durasiMenit;
          status = evalRes.status;
        }
      }

      const candidateKey = buildRecordContentKey({
        tanggal,
        kategoriId: resolvedCategoryId,
        jamMulai,
        jamSelesai,
        durasiMenit,
        ruangan,
      });

      if (mode === 'append') {
        if (!sourceSignature) {
          const allCount = existingAllContentPool.get(candidateKey) || 0;
          if (allCount > 0) {
            existingAllContentPool.set(candidateKey, allCount - 1);
            const noSigCount = existingNoSigContentPool.get(candidateKey) || 0;
            if (noSigCount > 0) {
              existingNoSigContentPool.set(candidateKey, noSigCount - 1);
            }
            skippedDuplicates++;
            continue;
          }
        } else {
          const noSigCount = existingNoSigContentPool.get(candidateKey) || 0;
          if (noSigCount > 0) {
            existingNoSigContentPool.set(candidateKey, noSigCount - 1);
            const allCount = existingAllContentPool.get(candidateKey) || 0;
            if (allCount > 0) {
              existingAllContentPool.set(candidateKey, allCount - 1);
            }
            skippedDuplicates++;
            continue;
          }
        }
      }

      if (
        isBogusUndatedSummaryRecord({
          sumberInput: preserveMetadata && raw?.sumberInput === 'manual' ? 'manual' : 'excel_import',
          kategoriId: resolvedCategoryId,
          standarMenitSnapshot: standarSnapshot,
          jamMulai,
          jamSelesai,
          durasiMenit,
          ruangan,
        })
      ) {
        skippedDuplicates++;
        continue;
      }

      const kodePemeriksaan = explicitKode || allocateNextCode(tanggal);
      const safeRecId =
        preserveMetadata && explicitId && /^[a-zA-Z0-9_-]{4,128}$/.test(explicitId) && !existingIds.has(explicitId)
          ? explicitId
          : crypto.randomUUID();
      const sumberInput: LabExamRecord['sumberInput'] =
        preserveMetadata && raw?.sumberInput === 'manual' ? 'manual' : 'excel_import';

      const rec: LabExamRecord = {
        id: safeRecId,
        kodePemeriksaan,
        tanggal,
        kategoriId: resolvedCategoryId,
        kategoriNama: resolvedCategoryName,
        jamMulai,
        jamSelesai,
        durasiMenit,
        standarMenitSnapshot: standarSnapshot,
        status,
        ruangan,
        keterangan,
        sumberInput,
        sourceSignature: sourceSignature || undefined,
        createdBy:
          preserveMetadata && typeof raw?.createdBy === 'string' && raw.createdBy.trim()
            ? raw.createdBy.trim()
            : actor.username,
        createdAt:
          preserveMetadata && typeof raw?.createdAt === 'string' && raw.createdAt.trim()
            ? raw.createdAt.trim()
            : new Date().toISOString(),
        updatedBy:
          preserveMetadata && typeof raw?.updatedBy === 'string' && raw.updatedBy.trim()
            ? raw.updatedBy.trim()
            : undefined,
        updatedAt:
          preserveMetadata && typeof raw?.updatedAt === 'string' && raw.updatedAt.trim()
            ? raw.updatedAt.trim()
            : undefined,
      };
      existingIds.add(safeRecId);
      existingCodes.add(kodePemeriksaan);
      if (sourceSignature) existingSignatures.add(sourceSignature);
      inserted.push(rec);
    }

    if (mode === 'replace') {
      dbState.records = inserted;
      lastLocalRecordsMutationAt = Date.now();
      appendAuditLog(
        'IMPORT',
        'record',
        'batch_excel_replace',
        `Ganti seluruh data aplikasi dengan impor Excel: ${inserted.length} pemeriksaan tersimpan`,
        actor.username,
        actor.role
      );
      saveDatabase(dbState);
    } else if (inserted.length > 0) {
      dbState.records = [...inserted, ...baseRecords];
      lastLocalRecordsMutationAt = Date.now();
      appendAuditLog(
        'IMPORT',
        'record',
        'batch_excel_append',
        `Tambah impor Excel: ${inserted.length} pemeriksaan baru masuk (${skippedDuplicates} duplikat dilewati)`,
        actor.username,
        actor.role
      );
      saveDatabase(dbState);
    }

    res.json({
      mode,
      insertedCount: inserted.length,
      skippedDuplicates,
      totalRecords: dbState.records.length,
      inserted,
    });
  });

  app.delete('/api/records', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const deletedCount = dbState.records.length;
    dbState.records = [];
    lastLocalRecordsMutationAt = Date.now();
    appendAuditLog(
      'DELETE',
      'record',
      'clear_all',
      `Kosongkan seluruh data pemeriksaan (${deletedCount} transaksi dihapus oleh Administrator)`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);
    res.json({ ok: true, deletedCount });
  });

  app.delete('/api/records/by-year/:year', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const year = String(req.params.year || '').trim();
    if (!/^\d{4}$/.test(year)) {
      res.status(400).json({ error: 'Format tahun harus 4 digit (contoh: 2025).' });
      return;
    }

    const beforeCount = dbState.records.length;
    const kept = dbState.records.filter((r) => !r.tanggal.startsWith(`${year}-`));
    const deletedCount = beforeCount - kept.length;

    if (deletedCount === 0) {
      res.status(404).json({ error: `Tidak ada data pemeriksaan untuk tahun ${year}.` });
      return;
    }

    dbState.records = kept;
    lastLocalRecordsMutationAt = Date.now();
    appendAuditLog(
      'DELETE',
      'record',
      `archive_year_${year}`,
      `Bersihkan data tahun ${year} setelah arsip (${deletedCount} transaksi dihapus, tersisa ${kept.length} transaksi)`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);
    res.json({ ok: true, year, deletedCount, remainingCount: kept.length });
  });

  app.put('/api/records/:id', (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const id = req.params.id;
    const idx = dbState.records.findIndex((r) => r.id === id);
    if (idx === -1) {
      res.status(404).json({ error: 'Data pemeriksaan tidak ditemukan.' });
      return;
    }

    const current = dbState.records[idx];
    const kodePemeriksaan = String(req.body?.kodePemeriksaan ?? current.kodePemeriksaan).trim().toUpperCase();
    const tanggal = String(req.body?.tanggal ?? current.tanggal).trim();
    const kategoriId = String(req.body?.kategoriId ?? current.kategoriId).trim();
    const jamMulai = String(req.body?.jamMulai ?? current.jamMulai).trim();
    const jamSelesai = String(req.body?.jamSelesai ?? current.jamSelesai).trim();
    const ruangan = String(req.body?.ruangan ?? current.ruangan).trim() || '-';
    const keterangan = String(req.body?.keterangan ?? current.keterangan).trim();

    if (!kodePemeriksaan || !/^\d{4}-\d{2}-\d{2}$/.test(tanggal)) {
      res.status(400).json({ error: 'Kode pemeriksaan dan tanggal (YYYY-MM-DD) wajib valid.' });
      return;
    }

    const dup = dbState.records.find(
      (r) => r.id !== id && r.kodePemeriksaan.toUpperCase() === kodePemeriksaan
    );
    if (dup) {
      res.status(409).json({
        error: `Kode pemeriksaan ${kodePemeriksaan} sudah digunakan oleh transaksi lain.`,
      });
      return;
    }

    const rule = dbState.rules.find((r) => r.id === kategoriId);
    if (!rule && kategoriId !== 'lainnya') {
      res.status(400).json({ error: 'Kategori pemeriksaan tidak valid.' });
      return;
    }

    const standardToUse = rule
      ? kategoriId !== current.kategoriId
        ? rule.standardMinutes
        : current.standarMenitSnapshot
      : current.standarMenitSnapshot;

    const evalRes = evaluateExamWaitTime(jamMulai, jamSelesai, standardToUse || 60);
    if (!evalRes.valid) {
      res.status(400).json({ error: evalRes.error || 'Validasi waktu tunggu gagal.' });
      return;
    }

    const updated: LabExamRecord = {
      ...current,
      kodePemeriksaan,
      tanggal,
      kategoriId: rule ? rule.id : 'lainnya',
      kategoriNama: rule ? rule.reportName : current.kategoriNama,
      jamMulai,
      jamSelesai,
      durasiMenit: evalRes.durasiMenit,
      standarMenitSnapshot: standardToUse,
      status: evalRes.status,
      ruangan,
      keterangan,
      updatedBy: actor.username,
      updatedAt: new Date().toISOString(),
    };

    dbState.records[idx] = updated;
    lastLocalRecordsMutationAt = Date.now();
    appendAuditLog(
      'UPDATE',
      'record',
      updated.id,
      `Ubah data ${updated.kodePemeriksaan} -> ${updated.status} (${updated.durasiMenit ?? 'Kosong'} mnt)`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);

    res.json({ record: updated });
  });

  app.delete('/api/records/:id', (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const id = req.params.id;
    const target = dbState.records.find((r) => r.id === id);
    if (!target) {
      res.status(404).json({ error: 'Data pemeriksaan tidak ditemukan.' });
      return;
    }

    dbState.records = dbState.records.filter((r) => r.id !== id);
    lastLocalRecordsMutationAt = Date.now();
    appendAuditLog(
      'DELETE',
      'record',
      id,
      `Hapus pemeriksaan ${target.kodePemeriksaan} (${target.tanggal}, ${target.kategoriNama})`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);

    res.json({ ok: true, deletedId: id });
  });

  app.put('/api/standards', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const nextRules = Array.isArray(req.body?.rules) ? (req.body.rules as CategoryRule[]) : null;
    const changeNote = String(req.body?.note || 'Pembaruan standar waktu tunggu').trim();
    if (!nextRules || nextRules.length === 0) {
      res.status(400).json({ error: 'Daftar standar pemeriksaan tidak boleh kosong.' });
      return;
    }

    const oldMap = new Map(dbState.rules.map((r) => [r.id, r]));
    const sanitized: CategoryRule[] = [];
    const newLogs: StandardChangeLog[] = [];

    for (const r of nextRules) {
      const mins = Number(r.standardMinutes);
      if (!r.id || !r.reportName?.trim() || Number.isNaN(mins) || mins < 1 || mins > 43200) {
        res.status(400).json({ error: `Standar menit untuk ${r.reportName || r.id} harus antara 1–43200 menit.` });
        return;
      }

      const prev = oldMap.get(r.id);
      const cleanRule: CategoryRule = {
        id: String(r.id).trim(),
        reportName: String(r.reportName).trim(),
        standardMinutes: Math.round(mins),
        keywords: Array.isArray(r.keywords) ? r.keywords.map((k) => String(k).trim()).filter(Boolean) : [],
        excludeKeywords: Array.isArray(r.excludeKeywords)
          ? r.excludeKeywords.map((k) => String(k).trim()).filter(Boolean)
          : [],
        enabled: Boolean(r.enabled),
        priority: Number(r.priority) || 10,
        notes: String(r.notes || '').trim(),
      };
      sanitized.push(cleanRule);

      if (!prev || prev.standardMinutes !== cleanRule.standardMinutes || prev.enabled !== cleanRule.enabled) {
        newLogs.push({
          id: crypto.randomUUID(),
          kategoriId: cleanRule.id,
          kategoriNama: cleanRule.reportName,
          standarLama: prev ? prev.standardMinutes : cleanRule.standardMinutes,
          standarBaru: cleanRule.standardMinutes,
          statusAktifLama: prev ? prev.enabled : cleanRule.enabled,
          statusAktifBaru: cleanRule.enabled,
          catatan: changeNote,
          retroactiveApplied: false,
          affectedRecordsCount: 0,
          changedBy: actor.username,
          changedAt: new Date().toISOString(),
        });
      }
    }

    dbState.rules = sanitized;
    lastLocalRulesMutationAt = Date.now();
    if (newLogs.length > 0) {
      dbState.standardHistory = [...newLogs, ...dbState.standardHistory];
      appendAuditLog(
        'STANDARD_UPDATE',
        'standard',
        newLogs.map((l) => l.kategoriId).join(','),
        `Perbarui ${newLogs.length} standar waktu tunggu (tanpa mengubah riwayat historis)`,
        actor.username,
        actor.role
      );
    }
    saveDatabase(dbState);
    persistCategoryRulesConfig(dbState.rules);

    res.json({
      rules: dbState.rules,
      standardHistory: dbState.standardHistory,
    });
  });

  app.post('/api/standards/recalculate', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const kategoriId = req.body?.kategoriId ? String(req.body.kategoriId).trim() : '';
    const rulesById = new Map(dbState.rules.map((r) => [r.id, r]));
    let affectedCount = 0;

    dbState.records = dbState.records.map((rec) => {
      if (kategoriId && rec.kategoriId !== kategoriId) return rec;
      const rule = rulesById.get(rec.kategoriId);
      if (!rule) return rec;

      const evalRes = evaluateExamWaitTime(rec.jamMulai, rec.jamSelesai, rule.standardMinutes);
      if (
        rec.standarMenitSnapshot !== rule.standardMinutes ||
        rec.status !== evalRes.status
      ) {
        affectedCount++;
      }
      return {
        ...rec,
        kategoriNama: rule.reportName,
        standarMenitSnapshot: rule.standardMinutes,
        durasiMenit: evalRes.durasiMenit,
        status: evalRes.status,
        updatedBy: actor.username,
        updatedAt: new Date().toISOString(),
      };
    });

    const targetName = kategoriId
      ? rulesById.get(kategoriId)?.reportName || kategoriId
      : 'Semua Kategori';
    const targetMins = kategoriId ? rulesById.get(kategoriId)?.standardMinutes || 0 : 0;

    dbState.standardHistory.unshift({
      id: crypto.randomUUID(),
      kategoriId: kategoriId || 'ALL',
      kategoriNama: targetName,
      standarLama: targetMins,
      standarBaru: targetMins,
      statusAktifLama: true,
      statusAktifBaru: true,
      catatan: 'Rekalkulasi historis disetujui secara eksplisit oleh Administrator',
      retroactiveApplied: true,
      affectedRecordsCount: affectedCount,
      changedBy: actor.username,
      changedAt: new Date().toISOString(),
    });

    appendAuditLog(
      'RECALCULATE',
      'standard',
      kategoriId || 'ALL',
      `Rekalkulasi historis untuk ${targetName} (${affectedCount} data diperbarui)`,
      actor.username,
      actor.role
    );
    lastLocalRecordsMutationAt = Date.now();
    saveDatabase(dbState);

    res.json({
      affectedCount,
      records: dbState.records,
      standardHistory: dbState.standardHistory,
    });
  });

  app.put('/api/settings', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const body = req.body || {};
    const target = Number(body.targetMutuPersen ?? dbState.systemSettings.targetMutuPersen);
    if (Number.isNaN(target) || target < 1 || target > 100) {
      res.status(400).json({ error: 'Target indikator mutu harus antara 1% – 100%.' });
      return;
    }

    dbState.systemSettings = normalizeSystemSettings(
      {
        targetMutuPersen: Math.round(target * 10) / 10,
        namaKepalaLab: String(body.namaKepalaLab ?? dbState.systemSettings.namaKepalaLab).trim(),
        nipKepalaLab: String(body.nipKepalaLab ?? dbState.systemSettings.nipKepalaLab).trim(),
        namaAtlmDefault: String(body.namaAtlmDefault ?? dbState.systemSettings.namaAtlmDefault).trim(),
        nipAtlmDefault: String(body.nipAtlmDefault ?? dbState.systemSettings.nipAtlmDefault).trim(),
        alamatPuskesmas: String(body.alamatPuskesmas ?? dbState.systemSettings.alamatPuskesmas).trim(),
      },
      dbState.systemSettings
    );
    lastLocalSettingsMutationAt = Date.now();

    appendAuditLog(
      'UPDATE',
      'system',
      'settings',
      `Perbarui pengaturan mutu (Target ${dbState.systemSettings.targetMutuPersen}%) & identitas penanda tangan`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);
    persistSystemSettingsConfig(dbState.systemSettings);
    res.json({ systemSettings: dbState.systemSettings });
  });

  app.put('/api/branding', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const current = dbState.branding || FACTORY_SANGASANGA_BRANDING;
    const nextBranding = normalizeBrandingConfig(req.body, current);
    dbState.branding = nextBranding;
    if (dbState.license && dbState.license.tier === 'trial') {
      dbState.license.licensedTo = nextBranding.institutionName;
    }
    appendAuditLog(
      'UPDATE',
      'system',
      'branding',
      `Perbarui identitas white-label instansi: ${nextBranding.institutionName}`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);
    res.json({ branding: dbState.branding });
  });

  app.get('/api/license/status', (_req, res) => {
    res.json({ license: getPublicLicenseStatus() });
  });

  app.post('/api/license/activate', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const mode = String(req.body?.mode || '').trim();
    const institutionName = String(
      req.body?.institutionName || dbState.branding?.institutionName || FACTORY_SANGASANGA_BRANDING.institutionName
    )
      .trim()
      .slice(0, 120);

    if (mode === 'start_trial_pro') {
      const expires = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
      dbState.license = {
        tier: 'trial_pro',
        licensedTo: institutionName,
        activatedAt: new Date().toISOString(),
        expiresAt: expires,
        licenseCodeMasked: 'TRIAL-PRO-7HARI',
        maxFacilities: 1,
      };
      appendAuditLog(
        'UPDATE',
        'system',
        'license',
        `Aktivasi uji coba Demo Pro 7 hari untuk ${institutionName}`,
        actor.username,
        actor.role
      );
      saveDatabase(dbState);
      res.json({ license: getPublicLicenseStatus() });
      return;
    }

    if (mode === 'reset_trial') {
      dbState.license = createDefaultLicense(institutionName);
      appendAuditLog(
        'UPDATE',
        'system',
        'license',
        'Status lisensi dikembalikan ke mode Uji Coba (Trial)',
        actor.username,
        actor.role
      );
      saveDatabase(dbState);
      res.json({ license: getPublicLicenseStatus() });
      return;
    }

    if (mode === 'activate_key') {
      const rawKey = String(req.body?.licenseKey || '').trim().toUpperCase();
      const match = /^LABR-(PRO|ENT)-([A-Z0-9]{4,10})-([A-F0-9]{8,12})$/.exec(rawKey);
      if (!match) {
        res.status(400).json({
          error: 'Format kode lisensi tidak valid. Gunakan format resmi LABR-PRO-XXXX-XXXXXXXX.',
        });
        return;
      }
      const [, tierCode, orgCode, sigHex] = match;
      const secret = getLicenseSigningSecret();
      const expectedSig = crypto
        .createHmac('sha256', secret)
        .update(`${tierCode}:${orgCode}`)
        .digest('hex')
        .toUpperCase()
        .slice(0, sigHex.length);

      const expectedBuf = Buffer.from(expectedSig, 'utf8');
      const submittedBuf = Buffer.from(sigHex, 'utf8');
      const sigValid =
        expectedBuf.length === submittedBuf.length &&
        crypto.timingSafeEqual(expectedBuf, submittedBuf);

      if (!sigValid) {
        res.status(403).json({
          error:
            'Kode lisensi tidak cocok dengan verifikasi server (LICENSE_SIGNING_SECRET). Pastikan kode berasal dari penerbit resmi.',
        });
        return;
      }

      const nextTier: LabLicenseTier = tierCode === 'ENT' ? 'enterprise_dinkes' : 'pro_faskes';
      dbState.license = {
        tier: nextTier,
        licensedTo: institutionName,
        activatedAt: new Date().toISOString(),
        expiresAt: null,
        licenseCodeMasked: `LABR-${tierCode}-${orgCode}-****`,
        maxFacilities: nextTier === 'enterprise_dinkes' ? 50 : 1,
      };
      appendAuditLog(
        'UPDATE',
        'system',
        'license',
        `Aktivasi lisensi ${nextTier === 'enterprise_dinkes' ? 'Multi-Faskes / Dinkes' : 'Pro Instansi'} untuk ${institutionName}`,
        actor.username,
        actor.role
      );
      saveDatabase(dbState);
      res.json({ license: getPublicLicenseStatus() });
      return;
    }

    res.status(400).json({ error: 'Mode aktivasi lisensi tidak dikenali.' });
  });

  app.get('/api/users', (_req, res) => {
    res.json({ users: dbState.users });
  });

  app.post('/api/users', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const username = String(req.body?.username || '').trim().toLowerCase();
    const fullName = String(req.body?.fullName || '').trim();
    const role: UserRole = req.body?.role === 'admin' ? 'admin' : 'atlm';

    if (!/^[a-z0-9_.-]{3,30}$/.test(username)) {
      res.status(400).json({ error: 'Username harus 3–30 karakter huruf kecil/angka/titik/garis bawah.' });
      return;
    }
    if (fullName.length < 3) {
      res.status(400).json({ error: 'Nama lengkap minimal 3 karakter.' });
      return;
    }
    if (dbState.users.some((u) => u.username.toLowerCase() === username)) {
      res.status(409).json({ error: `Username "${username}" sudah digunakan.` });
      return;
    }

    const user: AuthUser = {
      id: crypto.randomUUID(),
      username,
      fullName,
      role,
      active: true,
      createdAt: new Date().toISOString(),
    };
    dbState.users.push(user);
    appendAuditLog(
      'USER_MGMT',
      'user',
      user.id,
      `Tambah profil operator ${user.username} (${user.role === 'admin' ? 'Administrator' : 'Petugas ATLM'})`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);
    res.status(201).json({ user });
  });

  app.patch('/api/users/:id', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const id = req.params.id;
    const idx = dbState.users.findIndex((u) => u.id === id);
    if (idx === -1) {
      res.status(404).json({ error: 'Profil operator tidak ditemukan.' });
      return;
    }

    const current = dbState.users[idx];
    const nextActive = typeof req.body?.active === 'boolean' ? req.body.active : current.active;
    const nextRole: UserRole =
      req.body?.role === 'admin' ? 'admin' : req.body?.role === 'atlm' ? 'atlm' : current.role;

    const otherActiveAdmins = dbState.users.filter(
      (u) => u.id !== id && u.role === 'admin' && u.active
    );
    if (current.role === 'admin' && (!nextActive || nextRole !== 'admin') && otherActiveAdmins.length === 0) {
      res.status(400).json({ error: 'Minimal harus ada satu Administrator aktif dalam sistem.' });
      return;
    }

    const updated: AuthUser = {
      ...current,
      fullName: req.body?.fullName ? String(req.body.fullName).trim() : current.fullName,
      role: nextRole,
      active: nextActive,
    };

    dbState.users[idx] = updated;
    appendAuditLog(
      'USER_MGMT',
      'user',
      updated.id,
      `Perbarui operator ${updated.username} (Peran: ${updated.role}, Aktif: ${updated.active ? 'Ya' : 'Tidak'})`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);
    res.json({ user: updated });
  });

  app.get('/api/backup/export', (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    appendAuditLog(
      'BACKUP',
      'system',
      'json_export',
      'Ekspor cadangan data (Backup JSON) sistem laboratorium',
      actor.username,
      actor.role
    );
    saveDatabase(dbState);

    const brandName = dbState.branding?.institutionName || FACTORY_SANGASANGA_BRANDING.institutionName;
    const parentName = dbState.branding?.parentAuthority || '';
    res.json({
      exportedAt: new Date().toISOString(),
      institution: parentName ? `${brandName.toUpperCase()} — ${parentName.toUpperCase()}` : brandName.toUpperCase(),
      designer: dbState.branding?.footerCredit || 'LabRekap',
      version: dbState.version,
      records: dbState.records,
      rules: dbState.rules,
      standardHistory: dbState.standardHistory,
      systemSettings: dbState.systemSettings,
      branding: dbState.branding || FACTORY_SANGASANGA_BRANDING,
    });
  });

  app.post('/api/backup/restore', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const payload = req.body;
    if (!payload || !Array.isArray(payload.records) || !Array.isArray(payload.rules)) {
      res.status(400).json({ error: 'Format berkas cadangan JSON tidak valid.' });
      return;
    }

    dbState.records = payload.records;
    dbState.rules = normalizeCategoryRules(payload.rules, DEFAULT_CATEGORY_RULES);
    lastLocalRecordsMutationAt = Date.now();
    lastLocalRulesMutationAt = Date.now();
    persistCategoryRulesConfig(dbState.rules);
    if (Array.isArray(payload.standardHistory)) {
      dbState.standardHistory = payload.standardHistory;
    }
    if (payload.systemSettings && typeof payload.systemSettings === 'object') {
      dbState.systemSettings = normalizeSystemSettings(payload.systemSettings, dbState.systemSettings);
      lastLocalSettingsMutationAt = Date.now();
      persistSystemSettingsConfig(dbState.systemSettings);
    }
    if (payload.branding && typeof payload.branding === 'object') {
      dbState.branding = normalizeBrandingConfig(payload.branding, dbState.branding || FACTORY_SANGASANGA_BRANDING);
    }

    appendAuditLog(
      'RESTORE',
      'system',
      'json_restore',
      `Pemulihan data (Restore JSON): ${dbState.records.length} pemeriksaan & ${dbState.rules.length} standar`,
      actor.username,
      actor.role
    );
    saveDatabase(dbState);

    res.json({
      ok: true,
      recordsCount: dbState.records.length,
      rulesCount: dbState.rules.length,
    });
  });

  app.get('/api/records/integrity-check', (req, res) => {
    const month = typeof req.query.month === 'string' ? req.query.month.trim() : '';
    if (month && !/^\d{4}-\d{2}$/.test(month)) {
      res.status(400).json({ error: 'Format bulan harus YYYY-MM.' });
      return;
    }
    const report = findIntegrityIssues(dbState.records, month);
    res.json({
      month: month || 'ALL',
      totalScanned: report.totalScanned,
      bogusCount: report.bogusRecords.length,
      duplicateCount: report.duplicateIds.length,
      duplicateGroupCount: report.duplicateGroupCount,
      bogusSamples: report.bogusRecords.slice(0, 25),
      duplicateSamples: report.duplicateSamples,
    });
  });

  app.post('/api/records/cleanup-integrity', requireAdminRole, (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const month = typeof req.body?.month === 'string' ? req.body.month.trim() : '';
    if (month && !/^\d{4}-\d{2}$/.test(month)) {
      res.status(400).json({ error: 'Format bulan harus YYYY-MM.' });
      return;
    }
    const removeBogus = req.body?.removeBogus !== false;
    const removeDuplicates = req.body?.removeDuplicates !== false;

    const report = findIntegrityIssues(dbState.records, month);
    const deleteSet = new Set<string>();
    let removedBogusCount = 0;
    let removedDuplicateCount = 0;

    if (removeBogus) {
      for (const r of report.bogusRecords) {
        deleteSet.add(r.id);
        removedBogusCount++;
      }
    }
    if (removeDuplicates) {
      for (const id of report.duplicateIds) {
        if (!deleteSet.has(id)) {
          deleteSet.add(id);
          removedDuplicateCount++;
        }
      }
    }

    const deletedIds = Array.from(deleteSet);
    if (deletedIds.length > 0) {
      dbState.records = dbState.records.filter((r) => !deleteSet.has(r.id));
      lastLocalRecordsMutationAt = Date.now();
      appendAuditLog(
        'DELETE',
        'record',
        month ? `integrity_cleanup_${month}` : 'integrity_cleanup_all',
        `Pembersihan integritas data (${month || 'Semua Bulan'}): ${removedBogusCount} baris rekap tak valid & ${removedDuplicateCount} duplikat dihapus`,
        actor.username,
        actor.role
      );
      saveDatabase(dbState);
    }

    res.json({
      ok: true,
      deletedIds,
      removedBogusCount,
      removedDuplicateCount,
      totalRecords: dbState.records.length,
      records: dbState.records,
    });
  });

  app.post('/api/sync/hydrate', (req: OperatorRequest, res) => {
    const actor = req.activeOperator!;
    const incomingRecords = Array.isArray(req.body?.records) ? req.body.records : [];
    const incomingRules = Array.isArray(req.body?.rules) ? req.body.rules : [];
    const incomingSettings =
      req.body?.systemSettings && typeof req.body.systemSettings === 'object'
        ? (req.body.systemSettings as Partial<LabSystemSettings>)
        : null;
    const sourceLabel = String(req.body?.source || 'cloud').trim();

    let updatedAnything = false;
    const purgedBogusSet = new Set<string>();

    // Strip any legacy bogus undated summary rows already sitting in server state
    const cleanExisting: LabExamRecord[] = [];
    for (const r of dbState.records) {
      if (isBogusUndatedSummaryRecord(r)) {
        purgedBogusSet.add(r.id);
        updatedAnything = true;
      } else {
        cleanExisting.push(r);
      }
    }
    if (cleanExisting.length !== dbState.records.length) {
      dbState.records = cleanExisting;
      appendAuditLog(
        'DELETE',
        'record',
        `purge_bogus_sync_${sourceLabel}`,
        `Pembersihan otomatis ${purgedBogusSet.size} baris rekap tanpa tanggal & jam saat sinkronisasi ${sourceLabel}`,
        actor.username,
        actor.role
      );
    }

    if (incomingRules.length > 0) {
      const normalizedIncoming = normalizeCategoryRules(incomingRules, dbState.rules);
      const shouldApplyIncomingRules =
        !isFactoryDefaultCategoryRules(normalizedIncoming) ||
        isFactoryDefaultCategoryRules(dbState.rules);
      if (shouldApplyIncomingRules) {
        const mergedRulesMap = new Map(dbState.rules.map((r) => [r.id, r]));
        for (const r of normalizedIncoming) {
          mergedRulesMap.set(r.id, r);
        }
        dbState.rules = Array.from(mergedRulesMap.values()).sort(
          (a, b) => (b.priority || 0) - (a.priority || 0)
        );
        if (!isFactoryDefaultCategoryRules(dbState.rules)) {
          persistCategoryRulesConfig(dbState.rules);
        }
        updatedAnything = true;
      }
    }

    if (incomingSettings) {
      const normalized = normalizeSystemSettings(incomingSettings, dbState.systemSettings);
      if (!isFactoryDefaultSystemSettings(normalized)) {
        dbState.systemSettings = normalized;
        persistSystemSettingsConfig(normalized);
        updatedAnything = true;
      }
    }

    let mergedCount = 0;
    if (incomingRecords.length > 0) {
      const existingIndexById = new Map(dbState.records.map((r, idx) => [r.id, idx]));
      const existingIds = new Set(dbState.records.map((r) => r.id));
      const existingCodes = new Set(dbState.records.map((r) => r.kodePemeriksaan.toUpperCase()));
      const existingSignatures = new Set(
        dbState.records.map((r) => r.sourceSignature).filter((s): s is string => Boolean(s))
      );
      const existingNoSigContentPool = new Map<string, number>();
      const existingAllContentPool = new Map<string, number>();
      for (const r of dbState.records) {
        const ck = buildRecordContentKey(r);
        existingAllContentPool.set(ck, (existingAllContentPool.get(ck) || 0) + 1);
        if (!r.sourceSignature) {
          existingNoSigContentPool.set(ck, (existingNoSigContentPool.get(ck) || 0) + 1);
        }
      }

      const newRecords: LabExamRecord[] = [];
      for (const raw of incomingRecords) {
        const tanggal = String(raw?.tanggal || '').trim();
        if (!/^\d{4}-\d{2}-\d{2}$/.test(tanggal)) continue;
        const id = String(raw?.id || '').trim() || crypto.randomUUID();
        if (isBogusUndatedSummaryRecord(raw)) {
          if (raw?.id) purgedBogusSet.add(String(raw.id).trim());
          continue;
        }
        const kode = String(raw?.kodePemeriksaan || '').trim().toUpperCase();
        const sig = raw?.sourceSignature ? String(raw.sourceSignature).trim() : '';

        const existingIdx = existingIndexById.get(id);
        if (existingIdx !== undefined) {
          const cur = dbState.records[existingIdx];
          const rawCreatedBy = String(raw?.createdBy || '').trim();
          const rawCreatedAt = String(raw?.createdAt || '').trim();
          const rawKeterangan = String(raw?.keterangan || '').trim();
          const rawUpdatedBy = raw?.updatedBy ? String(raw.updatedBy).trim() : '';
          const rawUpdatedAt = raw?.updatedAt ? String(raw.updatedAt).trim() : '';
          const isPortalPlaceholder =
            cur.createdBy === 'cloud_portal' || cur.createdBy === 'portal_sync';
          const hasAuthoritativeCreator =
            Boolean(rawCreatedBy) &&
            rawCreatedBy !== 'cloud_portal' &&
            rawCreatedBy !== 'portal_sync';

          if (isPortalPlaceholder && hasAuthoritativeCreator) {
            cur.createdBy = rawCreatedBy;
            if (rawCreatedAt) cur.createdAt = rawCreatedAt;
            updatedAnything = true;
          }
          if (!cur.keterangan && rawKeterangan) {
            cur.keterangan = rawKeterangan;
            updatedAnything = true;
          }
          if (!cur.sourceSignature && sig) {
            cur.sourceSignature = sig;
            existingSignatures.add(sig);
            updatedAnything = true;
          }
          if (!cur.updatedBy && rawUpdatedBy) {
            cur.updatedBy = rawUpdatedBy;
            if (rawUpdatedAt) cur.updatedAt = rawUpdatedAt;
            updatedAnything = true;
          }
          continue;
        }
        if (sig && existingSignatures.has(sig)) continue;
        if (kode && existingCodes.has(kode)) continue;

        const rec: LabExamRecord = {
          id,
          kodePemeriksaan: kode || `LAB-${tanggal.slice(2, 4)}${tanggal.slice(5, 7)}-${String(newRecords.length + existingIds.size + 1).padStart(4, '0')}`,
          tanggal,
          kategoriId: String(raw?.kategoriId || 'lainnya'),
          kategoriNama: String(raw?.kategoriNama || 'Pemeriksaan Lainnya'),
          jamMulai: String(raw?.jamMulai || ''),
          jamSelesai: String(raw?.jamSelesai || ''),
          durasiMenit: typeof raw?.durasiMenit === 'number' ? raw.durasiMenit : null,
          standarMenitSnapshot: Number(raw?.standarMenitSnapshot ?? 0),
          status:
            raw?.status === 'MEMENUHI STANDAR' ||
            raw?.status === 'TIDAK MEMENUHI STANDAR' ||
            raw?.status === 'DATA TIDAK LENGKAP'
              ? raw.status
              : 'DATA TIDAK LENGKAP',
          ruangan: String(raw?.ruangan || '-').trim() || '-',
          keterangan: String(raw?.keterangan || ''),
          sumberInput: raw?.sumberInput === 'manual' ? 'manual' : 'excel_import',
          sourceSignature: sig || undefined,
          createdBy: String(raw?.createdBy || actor.username),
          createdAt: String(raw?.createdAt || new Date().toISOString()),
          updatedBy: raw?.updatedBy ? String(raw.updatedBy) : undefined,
          updatedAt: raw?.updatedAt ? String(raw.updatedAt) : undefined,
        };

        const ck = buildRecordContentKey(rec);
        if (!sig) {
          const allCount = existingAllContentPool.get(ck) || 0;
          if (allCount > 0) {
            existingAllContentPool.set(ck, allCount - 1);
            const noSigCount = existingNoSigContentPool.get(ck) || 0;
            if (noSigCount > 0) {
              existingNoSigContentPool.set(ck, noSigCount - 1);
            }
            continue;
          }
        } else {
          const noSigCount = existingNoSigContentPool.get(ck) || 0;
          if (noSigCount > 0) {
            existingNoSigContentPool.set(ck, noSigCount - 1);
            const allCount = existingAllContentPool.get(ck) || 0;
            if (allCount > 0) {
              existingAllContentPool.set(ck, allCount - 1);
            }
            continue;
          }
        }

        existingIds.add(rec.id);
        existingCodes.add(rec.kodePemeriksaan);
        if (sig) existingSignatures.add(sig);
        newRecords.push(rec);
      }

      if (newRecords.length > 0) {
        dbState.records = [...newRecords, ...dbState.records];
        mergedCount = newRecords.length;
        updatedAnything = true;
        appendAuditLog(
          'RESTORE',
          'system',
          `sync_${sourceLabel}`,
          `Sinkronisasi otomatis dari ${sourceLabel}: +${mergedCount} pemeriksaan dipulihkan`,
          actor.username,
          actor.role
        );
      }
    }

    if (updatedAnything) {
      if (mergedCount > 0 || purgedBogusSet.size > 0) lastLocalRecordsMutationAt = Date.now();
      if (incomingRules.length > 0) lastLocalRulesMutationAt = Date.now();
      if (incomingSettings) lastLocalSettingsMutationAt = Date.now();
      saveDatabase(dbState);
    }

    res.json({
      ok: true,
      mergedCount,
      purgedBogusIds: Array.from(purgedBogusSet),
      totalRecords: dbState.records.length,
      records: dbState.records,
      rules: dbState.rules,
      systemSettings: dbState.systemSettings,
    });
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
