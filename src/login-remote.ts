/** Where the login file lives: one object that is written only when it is still the one that was read. */
import type { S3Client } from "@aws-sdk/client-s3";

/** Another save won: read again. */
export class Moved extends Error {
  constructor() {
    super("the login file was changed by another save");
    this.name = "Moved";
  }
}

/** A write over an object that is not there. */
export class Missing extends Error {
  constructor() {
    super("the login file is not in the bucket");
    this.name = "Missing";
  }
}

export interface FileVersion {
  id: string;
  at: string | null;
  bytes: number;
}

export interface LoginRemote {
  /** `same`: still the one with that etag. */
  read(
    etag?: string,
    signal?: AbortSignal,
  ): Promise<"same" | "missing" | { etag: string; body: Uint8Array }>;
  /** Answers the new etag. Throws `Moved` when the object is not the one named (or, to create, is there). */
  write(
    body: Uint8Array,
    when: { ifMatch: string } | { create: true },
    signal?: AbortSignal,
  ): Promise<string>;
  /** Newest first. */
  versions(signal?: AbortSignal): Promise<FileVersion[]>;
  readVersion(id: string, signal?: AbortSignal): Promise<Uint8Array>;
}

type Client = Pick<S3Client, "send">;

export interface S3LoginOptions {
  /** A function is called at the first request: an SDK client costs a CLI start 50 to 130 ms. */
  client: Client | (() => Client | Promise<Client>);
  bucket: string;
  key: string;
}

const statusOf = (err: unknown) =>
  (err as { $metadata?: { httpStatusCode?: number } })?.$metadata?.httpStatusCode;

/**
 * The object in S3. The bucket keeps old versions; the caller may do GetObject, GetObjectVersion,
 * PutObject on the key and ListBucket, ListBucketVersions on the bucket (without ListBucket a
 * missing object answers 403, not 404).
 */
export function s3LoginRemote(o: S3LoginOptions): LoginRemote {
  const at = { Bucket: o.bucket, Key: o.key };
  let made: Promise<Client> | undefined;
  const open = async () => {
    made ??= Promise.resolve(typeof o.client === "function" ? o.client() : o.client);
    // Not kept when it failed: a session that expired is renewed while this process runs.
    const client = await made.catch((err) => {
      made = undefined;
      throw err;
    });
    return { client, sdk: await import("@aws-sdk/client-s3") };
  };
  const opts = (signal?: AbortSignal) => (signal ? { abortSignal: signal } : {});
  const get = async (o: { IfNoneMatch?: string; VersionId?: string }, signal?: AbortSignal) => {
    const { client, sdk } = await open();
    const r = await client.send(new sdk.GetObjectCommand({ ...at, ...o }), opts(signal));
    if (!r.Body || !r.ETag) throw new Error("the login file came back without a body");
    return { etag: r.ETag, body: await r.Body.transformToByteArray() };
  };
  return {
    async read(etag, signal) {
      try {
        return await get(etag ? { IfNoneMatch: etag } : {}, signal);
      } catch (err) {
        if (statusOf(err) === 304) return "same";
        // A bucket that is not there is a wrong setting, not a missing file.
        if (statusOf(err) === 404 && (err as Error).name !== "NoSuchBucket") return "missing";
        throw err;
      }
    },
    async write(body, when, signal) {
      const { client, sdk } = await open();
      const only = "create" in when ? { IfNoneMatch: "*" } : { IfMatch: when.ifMatch };
      try {
        const put = { ...at, Body: body, ContentType: "application/gzip", ...only };
        const r = await client.send(new sdk.PutObjectCommand(put), opts(signal));
        if (!r.ETag) throw new Error("the login file was written, but no etag came back");
        return r.ETag;
      } catch (err) {
        if (statusOf(err) === 412 || statusOf(err) === 409) throw new Moved();
        if (statusOf(err) === 404 && (err as Error).name !== "NoSuchBucket") throw new Missing();
        throw err;
      }
    },
    async versions(signal) {
      const { client, sdk } = await open();
      const out: FileVersion[] = [];
      let next: { KeyMarker?: string | undefined; VersionIdMarker?: string | undefined } = {};
      for (;;) {
        const ask = new sdk.ListObjectVersionsCommand({ Bucket: o.bucket, Prefix: o.key, ...next });
        const r = await client.send(ask, opts(signal));
        for (const v of r.Versions ?? [])
          if (v.Key === o.key && v.VersionId)
            out.push({
              id: v.VersionId,
              at: v.LastModified?.toISOString() ?? null,
              bytes: v.Size ?? 0,
            });
        if (!r.IsTruncated) return out;
        next = { KeyMarker: r.NextKeyMarker, VersionIdMarker: r.NextVersionIdMarker };
      }
    },
    readVersion: async (id, signal) => (await get({ VersionId: id }, signal)).body,
  };
}

/** The same in memory, for tests. `drop` deletes the object; its versions stay. */
export function memoryLoginRemote(): LoginRemote & { drop(): void } {
  const kept: { id: string; at: string; body: Uint8Array }[] = [];
  let now: { id: string; body: Uint8Array } | null = null;
  return {
    drop() {
      now = null;
    },
    async read(etag) {
      if (!now) return "missing";
      return now.id === etag ? "same" : { etag: now.id, body: now.body };
    },
    async write(body, when) {
      if ("create" in when ? now : now && now.id !== when.ifMatch) throw new Moved();
      if (!now && !("create" in when)) throw new Missing();
      now = { id: `v${kept.length + 1}`, body: Uint8Array.from(body) };
      kept.unshift({ ...now, at: new Date().toISOString() });
      return now.id;
    },
    async versions() {
      return kept.map(({ id, at, body }) => ({ id, at, bytes: body.length }));
    },
    async readVersion(id) {
      const v = kept.find((k) => k.id === id);
      if (!v) throw new Error(`no version ${id} of the login file`);
      return v.body;
    },
  };
}
