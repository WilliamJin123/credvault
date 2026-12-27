/** What the kept states of a login say to a person: when, whose, which fields changed. Never a value. */
import { isDeepStrictEqual } from "node:util";
import { type Credential, credentialSchema } from "./credentials.js";

export interface CredentialVersion {
  version: number;
  /** When it was made. */
  at: string | null;
  username: string;
  /** Fields that differ from the version before (all set ones for the first); names only. */
  changed: string[];
  /** The login was removed here; `username` is the one it had. */
  removed?: true;
}

const FIELDS = Object.keys(credentialSchema.shape) as (keyof Credential)[];
const isSet = (v: unknown) => v !== undefined && !(Array.isArray(v) && v.length === 0);

/** The field names that differ between two states of a credential. */
export function changedFields(before: Credential | null, after: Credential): string[] {
  return FIELDS.filter((f) => (before ? !isDeepStrictEqual(before[f], after[f]) : isSet(after[f])));
}

/** Oldest first; `cred` null: removed. */
export function summarize(
  rows: { version: number; at: string | null; cred: Credential | null }[],
): CredentialVersion[] {
  return rows.map(({ version, at, cred }, i) => {
    const before = rows[i - 1]?.cred ?? null;
    if (!cred) return { version, at, username: before?.username ?? "", changed: [], removed: true };
    return { version, at, username: cred.username, changed: changedFields(before, cred) };
  });
}
