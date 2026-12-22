// OpenTelemetry bootstrap, PII-safe by construction: spans never carry cookies, CSRF tokens, bearer headers,
// challenge ids, codes or bodies. Loaded via NODE_OPTIONS="--import ./otel.mjs" so http is patched before listen.mjs
// runs. OFF unless OTHALA_OTLP_ENDPOINT (host:port) is set; with the three OTHALA_OTLP_TLS_* paths it exports over mTLS,
// without them in plaintext. Service name, environment and sampling are fixed; OTEL_EXPORTER_OTLP_* is never read.
// A telemetry failure must never take down the IdP: nothing here throws into the portal, it logs one stderr line.

import { X509Certificate } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { createSecureContext } from 'node:tls';
import { constants } from 'node:os';
import { context, propagation, trace } from '@opentelemetry/api';
import { AsyncLocalStorageContextManager } from '@opentelemetry/context-async-hooks';
import { CompositePropagator, ExportResultCode, W3CBaggagePropagator, W3CTraceContextPropagator } from '@opentelemetry/core';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import { HttpInstrumentation } from '@opentelemetry/instrumentation-http';
import { registerInstrumentations } from '@opentelemetry/instrumentation';
import { BatchSpanProcessor, ParentBasedSampler, TraceIdRatioBasedSampler, TracerProvider } from '@opentelemetry/sdk-trace';
import { resourceFromAttributes } from '@opentelemetry/resources';
import { ATTR_SERVICE_NAME } from '@opentelemetry/semantic-conventions';

// One log line, prefixed like listen.mjs.
function log(msg) {
  process.stderr.write(`[portal:otel] ${msg}\n`);
}

/**
 * The redaction contract, one `kind:name` string per rule; production and the per-rule mutation test
 * (portal/scripts/otel-redaction.test.mjs) build their redactor from it.
 */
export const RULES = Object.freeze([
  // Spans that target /admin are never exported.
  'drop-admin',
  // Query params whose VALUES are scrubbed, wherever a url-attr rule looks.
  'query-param:token',
  'query-param:code',
  'query-param:state',
  'query-param:login_challenge',
  'query-param:consent_challenge',
  'query-param:logout_challenge',
  'query-param:device_challenge',
  'query-param:user_code',
  'query-param:flow',
  // return_to can carry a nested URL that itself holds a challenge id.
  'query-param:return_to',
  // Attributes that may hold a '?'-bearing URL; url.query is a bare query string. The instrumentation emits only some of
  // them today; the rest keep an upgrade from opening a gap.
  'url-attr:http.url',
  'url-attr:http.target',
  'url-attr:url.full',
  'url-attr:url.path',
  'url-attr:http.route',
  'url-attr:url.query',
  // `http.{request,response}.header.<suffix>`: overwritten, not removed, so the trace shows presence.
  'header:cookie',
  'header:set-cookie',
  'header:authorization',
  'header:x-csrf-token',
  // SQL text can embed values.
  'delete:db.statement',
  'delete:db.query.text',
]);

// Placeholder written over any sensitive value.
const REDACTED = '[REDACTED]';

/** Header attribute to redact? Case-insensitive suffix match. */
function isSensitiveHeaderAttr(key, suffixes) {
  const k = key.toLowerCase();
  if (!k.startsWith('http.') || k.indexOf('.header.') === -1) return false;
  return suffixes.some((suffix) => k.endsWith(`.header.${suffix}`));
}

/** Scrub sensitive VALUES from a bare query string (no '?', path or fragment), keeping keys; shared by scrubUrl and `url.query`. */
function scrubQuery(query, params) {
  return query
    .split('&')
    .map((pair) => {
      const eq = pair.indexOf('=');
      if (eq === -1) return pair; // bare flag, no value to scrub
      const key = pair.slice(0, eq);
      return params.has(key.toLowerCase())
        ? `${key}=${REDACTED}`
        : pair;
    })
    .join('&');
}

/** Scrub sensitive query VALUES from a '?'-bearing string, keeping keys. Splits on the first '?' rather than URL-parsing, which throws on relative targets; the bare-query case is scrubQuery's. */
function scrubUrl(value, params) {
  const q = value.indexOf('?');
  if (q === -1) return value;
  const head = value.slice(0, q);
  // A trailing fragment carries no query params; keep it verbatim.
  let query = value.slice(q + 1);
  let frag = '';
  const h = query.indexOf('#');
  if (h !== -1) {
    frag = query.slice(h); // includes the '#'
    query = query.slice(0, h);
  }
  return `${head}?${scrubQuery(query, params)}${frag}`;
}

/** True if a span targets /admin/…, which is never exported. */
export function isAdminSpan(attributes) {
  if (!attributes) return false;
  // Prefer the parsed route/target, else scan the URL attrs; any /admin/ prefix is dropped.
  const candidates = [
    attributes['http.route'],
    attributes['http.target'],
    attributes['url.path'],
    attributes['http.url'],
    attributes['url.full'],
  ];
  for (const c of candidates) {
    if (typeof c !== 'string') continue;
    // Strip scheme://host so the prefix test sees the path.
    const path = c.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/]+/, '');
    if (path.startsWith('/admin/') || path === '/admin') return true;
  }
  return false;
}

/** Build the redactor for `rules`: it redacts a span's attributes in place and returns false when the span must be dropped. */
export function makeRedactor(rules) {
  const byKind = { 'drop-admin': [], 'query-param': [], 'url-attr': [], header: [], delete: [] };
  for (const rule of rules) {
    const [kind, name] = rule.split(':');
    // A rule nobody applies would read as protection.
    if (!Object.hasOwn(byKind, kind)) throw new Error(`unknown redaction rule ${rule}`);
    byKind[kind].push(name);
  }
  const params = new Set(byKind['query-param']);
  return (attributes) => {
    if (!attributes) return true;
    if (byKind['drop-admin'].length > 0 && isAdminSpan(attributes)) return false;
    for (const key of Object.keys(attributes)) {
      if (isSensitiveHeaderAttr(key, byKind.header)) attributes[key] = REDACTED;
    }
    for (const key of byKind.delete) delete attributes[key];
    for (const key of byKind['url-attr']) {
      if (typeof attributes[key] !== 'string') continue;
      // scrubUrl would pass a bare query string through unscrubbed.
      attributes[key] = (key === 'url.query' ? scrubQuery : scrubUrl)(attributes[key], params);
    }
    return true;
  };
}

/** Span processor enforcing the PII contract: /admin/ spans are dropped, all others redacted in place; wraps the delegate and intercepts only onEnd. */
export class RedactingSpanProcessor {
  constructor(delegate, redact) {
    this._delegate = delegate;
    this._redact = redact;
  }
  onStart(span, parentContext) {
    this._delegate.onStart(span, parentContext);
  }
  onEnd(span) {
    if (this._redact(span.attributes)) this._delegate.onEnd(span);
  }
  forceFlush() {
    return this._delegate.forceFlush();
  }
  shutdown() {
    return this._delegate.shutdown();
  }
}

// ── Export ──

const MINUTE_MS = 60_000;
const EXPORT_TIMEOUT_MS = 10_000;
const TLS_VARS = ['OTHALA_OTLP_TLS_CA', 'OTHALA_OTLP_TLS_CERT', 'OTHALA_OTLP_TLS_KEY'];

/** Tracing settings from the env: `{ off: reason }`, or the exporter URL, the TLS file paths (null in plaintext mode) and the host name. */
export function otlpConfig(env = process.env) {
  const read = (name) => (env[name] ?? '').trim();
  const endpoint = read('OTHALA_OTLP_ENDPOINT');
  if (!endpoint) return { off: 'OTHALA_OTLP_ENDPOINT unset' };
  const missing = TLS_VARS.filter((name) => !read(name));
  // Half a TLS config is a mistake, never a reason to send spans in plaintext.
  if (missing.length === 1 || missing.length === 2) {
    return { off: `${missing.join(' and ')} unset; set all of ${TLS_VARS.join(', ')} or none` };
  }
  const [ca, cert, key] = TLS_VARS.map(read);
  const tls = missing.length === 0 ? { ca, cert, key } : null;
  return { url: `${tls ? 'https' : 'http'}://${endpoint}/v1/traces`, tls, hostName: read('OTHALA_OTLP_HOST_NAME') || null };
}

/** The OTLP exporter for `url`; `tls` holds the PEM contents of ca, cert and key, or is null in plaintext mode. */
export function otlpExporter(url, tls = null) {
  // The exporter merges OTEL_EXPORTER_OTLP_*HEADERS under explicit headers, so passing `headers: {}` does not keep them
  // out: hide the variables while its constructor reads the env.
  const hidden = Object.entries(process.env).filter(([name]) => name.startsWith('OTEL_EXPORTER_OTLP_'));
  for (const [name] of hidden) delete process.env[name];
  try {
    return new OTLPTraceExporter({
      url,
      headers: {},
      compression: 'gzip',
      timeoutMillis: EXPORT_TIMEOUT_MS,
      // Set, not left to default: NODE_TLS_REJECT_UNAUTHORIZED=0 changes the default.
      httpAgentOptions: { ...tls, keepAlive: true, rejectUnauthorized: true },
    });
  } finally {
    Object.assign(process.env, Object.fromEntries(hidden));
  }
}

// A client certificate refused under TLS 1.3 often reaches the client as a broken connection, not as an alert.
const TLS_ERROR = /^(ERR_SSL_|ERR_TLS_|CERT_|UNABLE_TO_|SELF_SIGNED_|DEPTH_ZERO_|EPROTO$|ECONNRESET$|EPIPE$)/;

/**
 * SpanExporter that follows certificate rotation. The SDK exporter caches its agent, so a renewed leaf needs a new
 * exporter: `build` makes one from the PEM contents. Unusable files keep the current exporter, or fail exports until
 * the files are good when there is none yet.
 */
export class ReloadingExporter {
  #files;
  #build;
  #now;
  #checkedAt;
  #signature = null;
  #current = null;
  #retiring = new Set();
  #rebuiltOnFailure = false;
  #stopped = false;

  constructor(files, build, now) {
    this.#files = [files.ca, files.cert, files.key]; // in TLS_VARS order
    this.#build = build;
    this.#now = now;
    this.#checkedAt = now();
    this.#load();
  }

  export(spans, done) {
    const fail = (error) => done({ code: ExportResultCode.FAILED, error });
    if (this.#stopped) return fail(new Error('exporter is shut down'));
    if (this.#now() - this.#checkedAt >= MINUTE_MS) {
      this.#checkedAt = this.#now();
      this.#load();
    }
    if (!this.#current) return fail(Object.assign(new Error('no usable TLS files'), { code: 'TLS files not loaded' }));
    try {
      this.#current.export(spans, (result) => {
        if (result.code === ExportResultCode.SUCCESS) this.#rebuiltOnFailure = false;
        else if (TLS_ERROR.test(result.error?.code ?? '') && !this.#rebuiltOnFailure && !this.#stopped) {
          // Once per run of failures: an expired leaf recovers now, a refused one does not reread the files every batch.
          this.#rebuiltOnFailure = true;
          this.#load({ force: true });
        }
        done(result);
      });
    } catch (error) {
      fail(error);
    }
  }

  async forceFlush() {
    await Promise.all([this.#current?.forceFlush(), ...this.#retiring]);
  }

  async shutdown() {
    this.#stopped = true;
    await Promise.all([this.#current?.shutdown(), ...this.#retiring]);
  }

  /** Swap in an exporter built from the files when their mtime or size changed, or always when forced. */
  #load({ force = false } = {}) {
    try {
      // Taken before the read, so a write in between shows as a change at the next check.
      const signature = this.#files.map((path) => statSync(path)).map((s) => `${s.mtimeMs}:${s.size}`).join();
      if (!force && signature === this.#signature) return;
      const [ca, cert, key] = this.#files.map((path) => readFileSync(path));
      // createSecureContext rejects a mismatched pair but accepts a CA file that holds no certificate.
      new X509Certificate(ca);
      createSecureContext({ ca, cert, key });
      const previous = this.#current;
      this.#current = this.#build({ ca, cert, key });
      this.#signature = signature;
      if (previous) this.#retire(previous);
    } catch (err) {
      const kept = this.#current ? 'keeping the current certificate' : 'no spans exported until they load';
      // The variable's name, never its value: a key pasted in place of its path would land in the log.
      const name = TLS_VARS[this.#files.indexOf(err?.path)];
      log(`TLS files not loaded (${[err?.code ?? err?.message, name].filter(Boolean).join(' ')}), ${kept}`);
    }
  }

  /** Shut a replaced exporter down once its in-flight exports settle. */
  #retire(exporter) {
    const retired = exporter
      .forceFlush()
      .then(() => exporter.shutdown())
      .catch(() => {})
      .finally(() => this.#retiring.delete(retired));
    this.#retiring.add(retired);
  }
}

/** Failure reason for the log: a code or a class name, never the message, which can quote the collector's response. */
function failureReason(error) {
  if (typeof error?.code === 'number') return `HTTP ${error.code}`;
  // The one common failure the SDK gives no code.
  if (error?.message === 'Request timed out') return 'timeout';
  return error?.code ?? error?.name ?? 'unknown';
}

/** SpanExporter wrapper that makes loss visible: at most one stderr line a minute, with the spans dropped since the last one. */
export class LossLoggingExporter {
  #inner;
  #now;
  #dropped = 0;
  #loggedAt = -Infinity;

  constructor(inner, now) {
    this.#inner = inner;
    this.#now = now;
  }

  export(spans, done) {
    this.#inner.export(spans, (result) => {
      if (result.code !== ExportResultCode.SUCCESS) this.#lost(spans.length, result.error);
      done(result);
    });
  }

  async forceFlush() {
    await this.#inner.forceFlush?.();
  }

  shutdown() {
    return this.#inner.shutdown();
  }

  #lost(count, error) {
    this.#dropped += count;
    if (this.#now() - this.#loggedAt < MINUTE_MS) return;
    log(`export failed (${failureReason(error)}), spans dropped since the last report: ${this.#dropped}`);
    this.#dropped = 0;
    this.#loggedAt = this.#now();
  }
}

// ── Bootstrap ──

const SERVICE_NAME = 'othala-portal';
const SAMPLING_RATIO = 0.1;
const MAX_QUEUE_SIZE = 4096;

// Longest a termination signal waits for the final batch to flush before the process exits anyway.
const SHUTDOWN_BOUND_MS = 3000;

/** Start tracing iff OTHALA_OTLP_ENDPOINT is set; returns the TracerProvider, or null when disabled or init failed. `exporter` replaces the OTLP exporter and `now` the monotonic clock (tests). Never throws. */
export function startTelemetry(env = process.env, exporter = null, now = () => performance.now()) {
  const { off, url, tls, hostName } = otlpConfig(env);
  if (off) {
    log(`disabled (${off}) — no spans exported`);
    return null;
  }

  try {
    const resource = resourceFromAttributes({
      [ATTR_SERVICE_NAME]: SERVICE_NAME,
      'deployment.environment': 'production',
      // Given, not os.hostname(): inside a container that is the container's name.
      ...(hostName && { 'host.name': hostName }),
    });

    const traceExporter = new LossLoggingExporter(
      exporter ?? (tls ? new ReloadingExporter(tls, (pem) => otlpExporter(url, pem), now) : otlpExporter(url)),
      now,
    );

    // Batch, then redact: every exported span is scrubbed and admin spans never leave the process.
    const spanProcessor = new RedactingSpanProcessor(
      new BatchSpanProcessor({ exporter: traceExporter, maxQueueSize: MAX_QUEUE_SIZE }),
      makeRedactor(RULES),
    );

    const provider = new TracerProvider({
      resource,
      spanProcessors: [spanProcessor],
      sampler: new ParentBasedSampler({ root: new TraceIdRatioBasedSampler(SAMPLING_RATIO) }),
    });
    trace.setGlobalTracerProvider(provider);
    // Without these two, every request is a lone root span: no parent across async hops, no inbound traceparent.
    context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
    propagation.setGlobalPropagator(
      new CompositePropagator({ propagators: [new W3CTraceContextPropagator(), new W3CBaggagePropagator()] }),
    );
    registerInstrumentations({
      tracerProvider: provider,
      // HTTP instrumentation only: getNodeAutoInstrumentations() would pull in body-capturing ones.
      instrumentations: [
        new HttpInstrumentation({
          // Skip /admin/ spans at creation so their attributes are never built.
          ignoreIncomingRequestHook: (req) => {
            const url = req.url ?? '';
            const path = url.split('?')[0];
            return path.startsWith('/admin/') || path === '/admin';
          },
        }),
      ],
    });
    log(`enabled — service=${SERVICE_NAME} url=${url} (HTTP/JSON, ${tls ? 'mTLS' : 'plaintext'}, redaction on)`);

    // Flush the final batch, then exit; the timer bounds a dead or stalled collector. Exit status is 128 + signal.
    const terminate = (signal) => {
      const exit = () => process.exit(128 + constants.signals[signal]);
      setTimeout(exit, SHUTDOWN_BOUND_MS).unref();
      provider.shutdown().then(exit, exit);
    };
    process.once('SIGTERM', terminate);
    process.once('SIGINT', terminate);

    return provider;
  } catch (err) {
    // Non-fatal: log one line and continue without tracing.
    log(`init failed, continuing without telemetry: ${err?.message ?? err}`);
    return null;
  }
}

// Auto-start on import (the --import entrypoint); a no-op in unit tests unless an endpoint is set.
startTelemetry();
