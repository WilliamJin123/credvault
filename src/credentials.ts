/**
 * What it takes to sign in to a site, by site name (`github`, or
 * `google@ops` for a second account). Stored outside any repo or journal:
 * a sealed 0600 JSON file on a laptop, env entries in a container. Read at
 * the moment a login needs it, never carried on a plan or in a memo.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { z } from "zod";
import { type Cipher, isSealed, plainCipher } from "./cipher.js";
import { withFileLock, writeAtomic } from "./file-write.js";

const expandHome = (p: string) => (p.startsWith("~/") ? `${homedir()}${p.slice(1)}` : p);

/** A role name: lowercase, starts with a letter; never an `@`, so it cannot pass for a username. */
export const ROLE_NAME = /^[a-z][a-z0-9.-]{0,31}$/;

/** A detail name: camelCase, starts with a letter (`memberNumber`, `deliveryPostal`). */
export const DETAIL_NAME = /^[a-z][A-Za-z0-9]{0,31}$/;
/** Names a caller already gives a login's own fields; a detail never takes one. */
export const RESERVED_DETAILS: readonly string[] = [
  "username",
  "password",
  "code",
  "phone",
  "phoneLocal",
  "email",
];

export const credentialSchema = z
  .object({
    username: z.string().min(1),
    /** Absent when the account has none: it signs in through a provider (`via`). */
    password: z.string().min(1).optional(),
    /** The password before the last rotation: tried once when the site rejects the current one. */
    previousPassword: z.string().min(1).optional(),
    /** Sent to the site as the new password, not proven yet: the next sign-in types it first, then `password`. */
    tryingPassword: z.string().min(1).optional(),
    /** Base32 TOTP seed (the site's "manual entry key", spaces and dashes allowed); never a 6-digit code. */
    totpSecret: z
      .string()
      .transform((s) => s.replace(/[\s=-]/g, "").toUpperCase())
      .pipe(
        z
          .string()
          .regex(
            /^[A-Z2-7]{16,}$/,
            "totpSecret must be the base32 seed (16+ letters/digits), not a 6-digit code",
          ),
      )
      .optional(),
    /** One-time recovery codes the site handed out; used, then dropped. */
    recoveryCodes: z.array(z.string().min(1)).default([]),
    /** Where the site sends email codes; defaults to `username` when that is an address. */
    codesInbox: z.string().email().optional(),
    /** Passkeys enrolled by us (the virtual authenticator's export); loaded into the site's browser session. */
    passkeys: z
      .array(
        z.object({
          rpId: z.string(),
          credentialId: z.string(),
          privateKey: z.string(),
          userHandle: z.string().optional(),
          signCount: z.number(),
          isResidentCredential: z.boolean(),
        }),
      )
      .default([]),
    /** Sign in through this identity provider's button (`google`) instead of a password; the provider's own credential does the work. */
    via: z.string().min(1).optional(),
    /**
     * A tripwire, not an account: nothing legitimate ever reads it. A `get`
     * of a canary is an alarm (see canary.ts), and its password belongs on
     * no host.
     */
    canary: z.boolean().optional(),
    /** Where the sign-in page is, when the caller knows no login page of its own for the site. */
    url: z.string().url().optional(),
    /** When the account was made; a minted credential without it is a signup still owed. */
    madeAt: z.string().datetime().optional(),
    /**
     * What the account is for on its site (`main`, `alt`, `brand`): names a
     * caller asks for instead of the username. One account per role per
     * site is the caller's rule to keep; the store only holds them.
     */
    roles: z
      .array(z.string().regex(ROLE_NAME, "a role is a lowercase word (a-z, 0-9, . and -)"))
      .optional(),
    /**
     * Fixed facts the site asks for besides the login (a member number, a
     * delivery postal code, a home store), by name. Sealed with the rest.
     */
    details: z
      .record(
        z
          .string()
          .regex(DETAIL_NAME, "a detail name is camelCase (a-z, A-Z, 0-9), starts with a-z")
          .refine((k) => !RESERVED_DETAILS.includes(k), "that name is a login field"),
        z.string().min(1),
      )
      .optional(),
  })
  .refine((c) => c.password || c.via, { message: "a credential has a password or a via provider" });

export type Credential = z.infer<typeof credentialSchema>;
export type CredentialInput = z.input<typeof credentialSchema>;

export interface LoginPutOptions {
  /** This whole login, over whatever is there. Only `vaultCredentials` asks for it; the other stores always do so. */
  replace?: boolean;
}

export interface CredentialStore {
  get(site: string): Promise<Credential | null>;
  put(site: string, cred: CredentialInput, o?: LoginPutOptions): Promise<void>;
  /** Site names only; never values. */
  list(): Promise<string[]>;
  /** Forget a site's credential; true when there was one. Kept history stays (restorable). Absent on read-only stores. */
  remove?(site: string): Promise<boolean>;
}

/** A store on this machine. */
export interface LocalCredentialStore extends CredentialStore {
  remove(site: string): Promise<boolean>;
}

const fileSchema = z.object({ sites: z.record(z.string(), credentialSchema) });

/**
 * `{ "sites": { "<site>": Credential } }` at `path`, mode 0600, written
 * atomically, sealed with `cipher` (a plain file written earlier is still
 * read, and sealed on the next write).
 */
export function fileCredentials(path: string, cipher: Cipher = plainCipher): LocalCredentialStore {
  const file = expandHome(path);
  type Data = { sites: Record<string, Credential> };
  // Opened and parsed once per version of the file: a `list` + `get` per name is one read, and
  // a file another process rewrote (its mtime or size moved) is read again. A stat per call.
  let cached: { stamp: string; data: Data } | null = null;
  const read = (): Data => {
    if (!existsSync(file)) {
      cached = null;
      return { sites: {} };
    }
    const st = statSync(file);
    const stamp = `${st.mtimeMs}:${st.size}`;
    if (cached?.stamp === stamp) return cached.data;
    const raw = readFileSync(file, "utf8");
    const data = fileSchema.parse(JSON.parse(isSealed(raw) ? cipher.open(raw) : raw));
    cached = { stamp, data };
    return data;
  };
  /** Under the file's lock: the site as `next`, or without it. */
  const write = (site: string, next: Credential | null) => {
    const { [site]: _had, ...rest } = read().sites;
    const sites = next ? { ...rest, [site]: next } : rest;
    writeAtomic(file, cipher.seal(JSON.stringify({ sites }, null, 2)));
    cached = null;
  };
  return {
    async get(site) {
      return read().sites[site] ?? null;
    },
    async put(site, cred) {
      const parsed = credentialSchema.parse(cred);
      await withFileLock(file, () => write(site, parsed));
    },
    async list() {
      return Object.keys(read().sites);
    },
    async remove(site) {
      return withFileLock(file, () => {
        if (!read().sites[site]) return false;
        write(site, null);
        return true;
      });
    },
  };
}

export function memoryCredentials(
  init: Record<string, CredentialInput> = {},
): LocalCredentialStore {
  const sites = new Map(Object.entries(init).map(([k, v]) => [k, credentialSchema.parse(v)]));
  return {
    async get(site) {
      return sites.get(site) ?? null;
    },
    async put(site, cred) {
      sites.set(site, credentialSchema.parse(cred));
    },
    async list() {
      return [...sites.keys()];
    },
    async remove(site) {
      return sites.delete(site);
    },
  };
}

/** How credentials travel as env: `<prefix><SITE>_<FIELD>`. Each app picks its own prefix. */
export interface EnvNaming {
  /** Default `CRED_`. */
  prefix?: string;
}

export const DEFAULT_PREFIX = "CRED_";

/** `CRED_<SITE>_<FIELD>`: the env name a credential field travels under. */
export function credentialEnvName(site: string, field: string, o: EnvNaming = {}): string {
  return `${o.prefix ?? DEFAULT_PREFIX}${envSiteName(site)}_${field}`;
}

/**
 * `google@ops` → `GOOGLE__OPS`, `google-admin` → `GOOGLE_ADMIN`,
 * `google@will@a.com` → `GOOGLE__WILL__A___COM`: `@` and `.` keep their
 * own marks so `list` reads the site back as it was put.
 */
export const envSiteName = (site: string): string =>
  site
    .replace(/@/g, "__")
    .replace(/\./g, "___")
    .replace(/[^a-zA-Z0-9_]+/g, "_")
    .toUpperCase();
const USERNAME = "_USERNAME";
export const siteFromEnvName = (s: string): string =>
  s.toLowerCase().replace(/___/g, ".").replace(/__/g, "@").replace(/_/g, "-");

/** Fields that travel as plain strings, and the list fields that travel as JSON. */
const STRING_FIELDS = [
  ["USERNAME", "username"],
  ["PASSWORD", "password"],
  ["PREVIOUS_PASSWORD", "previousPassword"],
  ["TRYING_PASSWORD", "tryingPassword"],
  ["TOTP_SECRET", "totpSecret"],
  ["VIA", "via"],
  ["CODES_INBOX", "codesInbox"],
  ["URL", "url"],
  ["MADE_AT", "madeAt"],
] as const;
const JSON_FIELDS = [
  ["RECOVERY_CODES", "recoveryCodes"],
  ["PASSKEYS", "passkeys"],
  ["ROLES", "roles"],
  ["DETAILS", "details"],
] as const;
/** Every env field a credential can use. */
export const CREDENTIAL_ENV_FIELDS: readonly string[] = [...STRING_FIELDS, ...JSON_FIELDS].map(
  ([f]) => f,
);

/**
 * A credential as env entries, every field of it: the strings as they are,
 * recovery codes, passkeys, roles and details as JSON. Empty fields are left out.
 */
export function credentialEnv(
  site: string,
  cred: Credential,
  o: EnvNaming = {},
): { name: string; value: string }[] {
  const fields: [string, string | undefined][] = [
    ...STRING_FIELDS.map(([f, k]): [string, string | undefined] => [f, cred[k]]),
    ...JSON_FIELDS.map(([f, k]): [string, string | undefined] => [
      f,
      cred[k] && Object.keys(cred[k]).length ? JSON.stringify(cred[k]) : undefined,
    ]),
  ];
  return fields
    .filter((f): f is [string, string] => Boolean(f[1]))
    .map(([field, value]) => ({ name: credentialEnvName(site, field, o), value }));
}

/**
 * `CRED_<SITE>_<FIELD>`: the container form, where a Secret becomes env.
 * Read-only.
 */
export function envCredentials(
  env: NodeJS.ProcessEnv = process.env,
  o: EnvNaming = {},
): CredentialStore {
  const prefix = o.prefix ?? DEFAULT_PREFIX;
  const key = (site: string, field: string) => credentialEnvName(site, field, o);
  return {
    async get(site) {
      const username = env[key(site, "USERNAME")];
      if (!username || !(env[key(site, "PASSWORD")] || env[key(site, "VIA")])) return null;
      const out: Record<string, unknown> = {};
      for (const [f, k] of STRING_FIELDS) {
        const v = env[key(site, f)];
        if (v) out[k] = v;
      }
      for (const [f, k] of JSON_FIELDS) {
        const v = env[key(site, f)];
        if (!v) continue;
        try {
          out[k] = JSON.parse(v);
        } catch {
          throw new Error(`credentials for ${site}: ${key(site, f)} is not JSON`);
        }
      }
      return credentialSchema.parse(out);
    },
    async put(site) {
      throw new Error(`credentials for ${site}: env store is read-only; set ${key(site, "*")}`);
    },
    async list() {
      return Object.keys(env)
        .map((k) =>
          k.startsWith(prefix) && k.endsWith(USERNAME)
            ? k.slice(prefix.length, -USERNAME.length)
            : undefined,
        )
        .filter((s): s is string => Boolean(s))
        .map(siteFromEnvName);
    },
  };
}

/** First store that has the site wins; writes go to `write`, which defaults to the last store. */
export function layeredCredentials(
  stores: CredentialStore[],
  write: CredentialStore | undefined = stores.at(-1),
): CredentialStore {
  const first = write;
  if (!first) throw new Error("layeredCredentials needs at least one store");
  return {
    async get(site) {
      for (const s of stores) {
        const c = await s.get(site);
        if (c) return c;
      }
      return null;
    },
    put: (site, cred, o) => first.put(site, cred, o),
    async list() {
      const all = await Promise.all(stores.map((s) => s.list()));
      return [...new Set(all.flat())];
    },
    async remove(site) {
      const gone = await Promise.all(stores.map((s) => s.remove?.(site) ?? false));
      return gone.some(Boolean);
    },
  };
}
