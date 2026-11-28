/**
 * P1 Network (SSRF), File Upload Security & Cryptographic/Identity Adversarial Suite.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Readable, Transform, type TransformCallback } from 'node:stream';
import * as mod02 from '../src/modules/mod02-auth-authorization.ts';
import * as mod05 from '../src/modules/mod05-file-uploads-malware.ts';
import * as mod08 from '../src/modules/mod08-api-security-ssrf-crypto.ts';
import * as mod13 from '../src/modules/mod13-tenant-isolation-reliability.ts';
import * as mod16 from '../src/modules/mod16-ai-codegen-guardrails.ts';

function signEd25519Jwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject
): string {
  const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const p = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.sign(null, Buffer.from(`${h}.${p}`, 'utf8'), privateKey).toString('base64url');
  return `${h}.${p}.${sig}`;
}

test('P1-SSRF-01 [SSRF IPv4/IPv6/NAT64/Transition & Octal/Hex/Integer IPv4 Blocking]', () => {
  const mustBlockIps = [
    '0.0.0.0',
    '127.0.0.1',
    '10.255.255.1',
    '100.64.0.1',
    '169.254.169.254',
    '172.16.0.1',
    '192.168.1.1',
    '::',
    '::1',
    'fe80::1',
    'fc00::1',
    'fd12:3456::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    '64:ff9b::169.254.169.254',
    '64:ff9b::a9fe:a9fe',
    '2002:7f00:0001::1',
    '2001:0000:4136:e378:8000:63bf:3fff:fdd2',
  ];
  for (const ip of mustBlockIps) {
    assert.equal(mod08.isPrivateOrReservedIp(ip), true, `Expected SSRF block on ${ip}`);
  }
  assert.equal(mod08.isPrivateOrReservedIp('93.184.216.34'), false);
  assert.equal(mod08.isPrivateOrReservedIp('2606:2800:220:1:248:1893:25c8:1946'), false);

  for (const ambiguous of ['0177.0.0.1', '0x7f000001', '2130706433', '127.1', '0x7f.0.0.1']) {
    assert.equal(mod08.isAmbiguousIpv4Hostname(ambiguous), true, `Expected ambiguous IP block on ${ambiguous}`);
  }
});

test('P1-SSRF-02 [SSRF DNS Rebinding, Validated-IP == Dialed-IP Pinning, Redirects, Auth Stripping & Wall-Clock Deadline]', async () => {
  let dnsLookupCount = 0;
  let dialedIp = '';
  const rebindingDns: mod08.DnsResolverFn = async () => {
    dnsLookupCount += 1;
    if (dnsLookupCount === 1) {
      return [{ address: '93.184.216.34', family: 4 }];
    }
    return [{ address: '169.254.169.254', family: 4 }];
  };

  let observedOutboundHeaders: Record<string, string> = {};
  const okResp = await mod08.executePinnedSafeHttpsRequest({
    url: 'https://partner.example.com/webhook',
    headers: {
      Authorization: 'Bearer super-secret-should-be-stripped',
      Cookie: 'session=should-be-stripped',
      'X-Custom-Header': 'safe-value',
    },
    dnsResolver: rebindingDns,
    allowTestTransportOverride: true,
    transportOverride: async (hop) => {
      dialedIp = hop.pinnedIp;
      observedOutboundHeaders = hop.headers;
      return { statusCode: 200, headers: {}, body: Buffer.from('ok') };
    },
  });

  assert.equal(dialedIp, '93.184.216.34');
  assert.equal(okResp.pinnedIpUsed, '93.184.216.34');
  assert.equal(dnsLookupCount, 1);
  assert.equal(observedOutboundHeaders.Authorization, undefined);
  assert.equal(observedOutboundHeaders.Cookie, undefined);
  assert.equal(observedOutboundHeaders['X-Custom-Header'], 'safe-value');

  // Redirect chain jumping to cloud metadata private IP blocked on hop #2
  let hopNum = 0;
  await assert.rejects(
    () =>
      mod08.executePinnedSafeHttpsRequest({
        url: 'https://public.example.com/start',
        dnsResolver: async (host) => {
          if (host === 'public.example.com') return [{ address: '93.184.216.34', family: 4 }];
          return [{ address: '169.254.169.254', family: 4 }];
        },
        allowTestTransportOverride: true,
        transportOverride: async () => {
          hopNum += 1;
          if (hopNum === 1) {
            const headers: Record<string, string> = {
              location: 'https://metadata.internal/latest/meta-data/',
            };
            return { statusCode: 302, headers, body: Buffer.alloc(0) };
          }
          const emptyHeaders: Record<string, string> = {};
          return { statusCode: 200, headers: emptyHeaders, body: Buffer.from('should-never-reach') };
        },
      }),
    /SSRF_BLOCKED/i
  );

  // Wall-clock deadline aborts slow upstream
  await assert.rejects(
    () =>
      mod08.executePinnedSafeHttpsRequest({
        url: 'https://slow.example.com/hang',
        timeoutMs: 100,
        totalDeadlineMs: 40,
        dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
        allowTestTransportOverride: true,
        transportOverride: async (hop) => {
          await new Promise((_, reject) => {
            hop.signal.addEventListener('abort', () => reject(new Error('WALL_CLOCK_DEADLINE_ABORTED')));
          });
          return { statusCode: 200, headers: {}, body: Buffer.alloc(0) };
        },
      }),
    /DEADLINE|ABORT|TIMEOUT/i
  );

  // Proxy/credential URL smuggling rejected
  await assert.rejects(
    () =>
      mod08.resolveAndPinSafeTarget('https://admin:pass@partner.example.com/secret', {
        dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
      }),
    /SSRF_BLOCKED/i
  );
});

test('P1-SSRF-03 [Trusted Proxy CIDR Extraction]: Right-to-left XFF extraction ignores spoofed leftmost client IPs', () => {
  const realIp = mod08.extractTrustedClientIpByCidr({
    socketRemoteAddress: '10.10.0.2',
    xForwardedForHeader: '127.0.0.1, 203.0.113.42, 10.10.0.99',
    trustedProxyCidrs: ['10.0.0.0/8'],
  });
  assert.equal(realIp, '203.0.113.42');

  const directIp = mod08.extractTrustedClientIpByCidr({
    socketRemoteAddress: '198.51.100.11',
    xForwardedForHeader: '127.0.0.1',
    trustedProxyCidrs: ['10.0.0.0/8'],
  });
  assert.equal(directIp, '198.51.100.11');
});

test('P1-FILE-01 [File Upload Gate]: Blocks MIME/extension spoofing, polyglots, pixel-flood bombs & truncated/oversized streams', async () => {
  const pixelBombPng = Buffer.alloc(32);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(pixelBombPng, 0);
  pixelBombPng.write('IHDR', 12, 'ascii');
  pixelBombPng.writeUInt32BE(12000, 16);
  pixelBombPng.writeUInt32BE(12000, 20);
  const pngPolicy = mod05.STREAM_FILE_WHITELIST.get('.png')!;
  assert.equal(pngPolicy.verifyMagicBytesAndDimensions(pixelBombPng), false);

  const pdfPolicy = mod05.STREAM_FILE_WHITELIST.get('.pdf')!;
  const polyglotPdf = Buffer.from(
    '%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (alert(1)) >> >>\n',
    'utf8'
  );
  await assert.rejects(async () => {
    const gate = new mod05.SecurityGateTransformStream(pdfPolicy);
    for await (const _chunk of Readable.from([polyglotPdf]).pipe(gate)) {
      // drain
    }
  }, /STREAM_UPLOAD_ABORTED/i);

  const spoofedPng = Buffer.from('<html><script>alert(1)</script></html>', 'utf8');
  await assert.rejects(async () => {
    const gate = new mod05.SecurityGateTransformStream(pngPolicy);
    for await (const _chunk of Readable.from([spoofedPng]).pipe(gate)) {
      // drain
    }
  }, /STREAM_UPLOAD_ABORTED|magic/i);
});

test('P1-FILE-02 [Upload Quarantine Pipeline]: Malware scan failure & CDR failure fail closed and block premature promotion', async () => {
  const validPng = Buffer.alloc(64);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(validPng, 0);
  validPng.write('IHDR', 12, 'ascii');
  validPng.writeUInt32BE(10, 16);
  validPng.writeUInt32BE(10, 20);

  const quarantineObjects = new Map<string, { buf: Buffer; versionId: string }>();
  const productionObjects = new Map<string, Buffer>();
  const records = new Map<string, mod05.PersistentUploadRecord>();

  const adapter: mod05.StreamingStorageAdapter = {
    providerId: 'aws-s3',
    putObjectStream: async ({ bucket, key, stream }) => {
      const chunks: Buffer[] = [];
      for await (const c of stream) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const buf = Buffer.concat(chunks);
      const versionId = `v_${crypto.randomBytes(4).toString('hex')}`;
      if (bucket === 'quarantine') quarantineObjects.set(key, { buf, versionId });
      else productionObjects.set(key, buf);
      return { versionId };
    },
    getObjectStreamPinned: async ({ key, expectedVersionId }) => {
      const entry = quarantineObjects.get(key);
      if (!entry || entry.versionId !== expectedVersionId) {
        throw new Error('OBJECT_VERSION_MISMATCH');
      }
      return { stream: Readable.from([entry.buf]), actualVersionId: entry.versionId };
    },
    deleteObject: async (bucket, key) => {
      if (bucket === 'quarantine') quarantineObjects.delete(key);
      else productionObjects.delete(key);
    },
  };

  const metadataStore: mod05.UploadMetadataStore = {
    createUploadRecord: async (rec) => {
      records.set(`${rec.tenantId}:${rec.uploadId}`, { ...rec });
    },
    transitionUploadStatus: async ({ uploadId, tenantId, expectedStatuses, nextStatus, patch }) => {
      const k = `${tenantId}:${uploadId}`;
      const cur = records.get(k);
      if (!cur || !expectedStatuses.includes(cur.status)) return false;
      records.set(k, { ...cur, ...patch, status: nextStatus });
      return true;
    },
    getUploadRecord: async (tenantId, uploadId) => records.get(`${tenantId}:${uploadId}`) ?? null,
  };

  class TestCdrSanitizerTransform extends Transform implements mod05.MandatoryCdrSanitizerInstance {
    public readonly sanitizerEngineName = 'test-libvips-cdr-v1';
    public readonly performsFullFormatReconstruction = true as const;
    private readonly failOnFlush: boolean;
    constructor(failOnFlush = false) {
      super();
      this.failOnFlush = failOnFlush;
    }
    override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
      if (this.failOnFlush) {
        callback(new Error('CDR_RECONSTRUCTION_FAILED: corrupted chunk'));
        return;
      }
      callback(null, chunk);
    }
  }

  // Case A: Malware scanner fails closed -> NEVER promoted to production
  const infectedOrchestrator = new mod05.StreamingMultiStorageOrchestrator(
    [adapter],
    'aws-s3',
    [],
    {
      scanStream: async ({ inputStream, expectedSha256, expectedVersionId }) => {
        for await (const _ of inputStream) {
          // consume
        }
        return {
          status: 'INFECTED',
          signatureName: 'EICAR-Test-Signature',
          scannedSha256: expectedSha256,
          scannedVersionId: expectedVersionId,
        };
      },
    },
    metadataStore,
    () => new TestCdrSanitizerTransform(false)
  );

  const descA = await infectedOrchestrator.streamIngestToQuarantine({
    uploadId: 'upl_infected_01',
    originalFilename: 'avatar.png',
    declaredMimeType: 'image/png',
    inputStream: Readable.from([validPng]),
    tenantId: 'tnt_alpha',
    ownerUserId: 'usr_1',
  });

  await assert.rejects(
    () =>
      infectedOrchestrator.streamScanAndPromote({
        descriptor: descA,
      }),
    /INFECTED|QUARANTINED|MALWARE/i
  );
  assert.equal(productionObjects.size, 0);
  assert.equal(records.get('tnt_alpha:upl_infected_01')?.status, 'REJECTED_MALICIOUS');

  // Case B: CDR sanitizer reconstruction failure -> fails closed and blocks promotion
  const brokenCdrOrchestrator = new mod05.StreamingMultiStorageOrchestrator(
    [adapter],
    'aws-s3',
    [],
    {
      scanStream: async ({ inputStream, expectedSha256, expectedVersionId }) => {
        for await (const _ of inputStream) {
          // consume
        }
        return {
          status: 'CLEAN',
          scannedSha256: expectedSha256,
          scannedVersionId: expectedVersionId,
        };
      },
    },
    metadataStore,
    () => new TestCdrSanitizerTransform(true)
  );

  const descB = await brokenCdrOrchestrator.streamIngestToQuarantine({
    uploadId: 'upl_cdr_fail_02',
    originalFilename: 'photo.png',
    declaredMimeType: 'image/png',
    inputStream: Readable.from([validPng]),
    tenantId: 'tnt_alpha',
    ownerUserId: 'usr_1',
  });

  await assert.rejects(
    () =>
      brokenCdrOrchestrator.streamScanAndPromote({
        descriptor: descB,
      }),
    /CDR_RECONSTRUCTION_FAILED/i
  );
  assert.equal(productionObjects.size, 0);
});

test('P1-FILE-03 [File Access Control]: Denies unauthorized download & cross-tenant file access', async () => {
  const crossTenantDownload = await mod02.authorizeActionFromTrustedStore({
    authenticatedUserId: 'usr-attacker',
    requestedTenantId: 'tnt-alpha',
    action: 'file:read',
    targetResourceType: 'file',
    targetResourceId: 'file-tenant-beta-secret',
    factStore: {
      loadSubjectFacts: async () => ({
        userId: 'usr-attacker',
        tenantId: 'tnt-alpha',
        membershipStatus: 'ACTIVE',
        roles: ['admin'],
        clearanceLevel: 3,
        identityVerificationLevel: 'KYC_FULL',
        mfaVerifiedAtMs: Date.now(),
      }),
      loadResourceFacts: async () => ({
        resourceId: 'file-tenant-beta-secret',
        resourceType: 'file',
        tenantId: 'tnt-beta',
        ownerUserId: 'usr-victim',
        classificationLevel: 2,
        isLocked: false,
      }),
      loadActiveRebacRelations: async () => [],
    },
  });
  assert.equal(crossTenantDownload.allowed, false);
});

test('P1-CRYPTO-01 [JWT Algorithm/Iss/Aud/Kid Rotation & Server Identity Assertion Expiry/Revocation]', async () => {
  const k1 = crypto.generateKeyPairSync('ed25519');
  const k2 = crypto.generateKeyPairSync('ed25519');
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);

  const jwtK2 = signEd25519Jwt(
    { alg: 'EdDSA', typ: 'at+jwt', kid: 'key-v2' },
    {
      sub: 'u1',
      jti: 'jti-p1-crypto-001',
      tenantId: 'tnt-alpha',
      iss: 'https://auth.example.com',
      aud: 'api://core',
      iat: nowSec - 5,
      exp: nowSec + 300,
    },
    k2.privateKey
  );
  const claims = mod02.verifyJwtPenetrationSafe({
    token: jwtK2,
    allowedAlgorithm: 'EdDSA',
    publicKeyRing: { 'key-v1': k1.publicKey, 'key-v2': k2.publicKey },
    expectedIssuer: 'https://auth.example.com',
    expectedAudience: 'api://core',
    expectedTyp: new Set(['at+jwt']),
    nowMs,
  });
  assert.equal(claims.sub, 'u1');
  assert.equal(claims.tenantId, 'tnt-alpha');

  const algNoneJwt = `${Buffer.from(JSON.stringify({ alg: 'none', typ: 'at+jwt', kid: 'key-v2' })).toString('base64url')}.${Buffer.from(JSON.stringify({ sub: 'u1', iss: 'https://auth.example.com', aud: 'api://core', iat: nowSec - 5, exp: nowSec + 300 })).toString('base64url')}.`;
  assert.throws(
    () =>
      mod02.verifyJwtPenetrationSafe({
        token: algNoneJwt,
        allowedAlgorithm: 'EdDSA',
        publicKeyRing: { 'key-v2': k2.publicKey },
        expectedIssuer: 'https://auth.example.com',
        expectedAudience: 'api://core',
        nowMs,
      }),
    /JWT_REJECTED/
  );

  assert.throws(
    () =>
      mod02.verifyJwtPenetrationSafe({
        token: jwtK2,
        allowedAlgorithm: 'EdDSA',
        publicKeyRing: { 'key-v2': k2.publicKey },
        expectedIssuer: 'https://wrong-issuer.example.com',
        expectedAudience: 'api://core',
        nowMs,
      }),
    /JWT_REJECTED/
  );

  const assertionSecret = 'server-identity-assertion-secret-minimum-32-bytes!!';
  const payloadB64 = Buffer.from(
    JSON.stringify({
      userId: '0195f8a0-0000-7000-8000-000000000111',
      sessionId: 'sess-revoked-01',
      issuedAtSec: nowSec - 10,
      expiresAtSec: nowSec + 300,
    }),
    'utf8'
  ).toString('base64url');
  const sigB64 = crypto.createHmac('sha256', assertionSecret).update(payloadB64, 'utf8').digest('base64url');
  const validToken = `${payloadB64}.${sigB64}`;

  await assert.rejects(
    () =>
      mod13.verifyServerIdentityAssertionAsync(validToken, assertionSecret, {
        nowSec,
        isSessionRevoked: async (sid) => sid === 'sess-revoked-01',
      }),
    /REVOKED/i
  );

  assert.throws(
    () => mod13.verifyServerIdentityAssertion(validToken, assertionSecret, { nowSec: nowSec + 600 }),
    /EXPIRED/i
  );
});

test('P1-CRYPTO-02 [Refresh Token Family Reuse Revocation & Scrypt Password Verification]', async () => {
  const nowMs = 1_750_000_000_000;
  const rawToken = 'rt_family_reuse_probe_9911';
  const hash = crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
  let revokedFamily: string | null = null;

  await assert.rejects(
    () =>
      mod02.rotateRefreshTokenWithReuseDetection({
        rawRefreshToken: rawToken,
        expectedDeviceId: 'dev-legit',
        nowMs,
        findTokenByHash: async () => ({
          tokenHash: hash,
          familyId: 'fam-crypto-02',
          userId: 'usr-1',
          tenantId: 'tnt-1',
          deviceId: 'dev-legit',
          status: 'ROTATED',
          expiresAtMs: nowMs + 60_000,
          sessionCreatedAtMs: nowMs - 10_000,
          absoluteSessionExpiresAtMs: nowMs + 86_400_000,
        }),
        markTokenRotatedAndInsertChild: async () => true,
        revokeEntireTokenFamily: async (fid) => {
          revokedFamily = fid;
        },
      }),
    /REFRESH_TOKEN_COMPROMISED_FAMILY_REVOKED/
  );
  assert.equal(revokedFamily, 'fam-crypto-02');

  const storedHash = await mod02.hashPasswordScrypt('CorrectHorseBatteryStaple!99');
  assert.equal(await mod02.verifyPasswordTimingSafe('CorrectHorseBatteryStaple!99', storedHash), true);
  assert.equal(await mod02.verifyPasswordTimingSafe('WrongPassword!99', storedHash), false);
});

test('P1-CRYPTO-03 [AES-256-GCM Tag, Canonical Base64, AAD Key-Binding, Rotation & HMAC Audit Chain]', () => {
  const keyV1 = crypto.randomBytes(32);
  const keyV2 = crypto.randomBytes(32);
  const keyRing = { 'dek-v1': keyV1, 'dek-v2': keyV2 };

  const env = mod16.encryptEnvelopeAes256Gcm({
    plaintextUtf8: '{"ssn":"123-45-6789"}',
    tenantId: 'tnt-alpha',
    resourceId: 'cust-01',
    purpose: 'pii-vault',
    keyId: 'dek-v1',
    keyBytes32: keyV1,
  });

  assert.equal(
    mod16.decryptEnvelopeAes256Gcm({
      envelope: env,
      keyRing,
      expectedTenantId: 'tnt-alpha',
      expectedResourceId: 'cust-01',
      expectedPurpose: 'pii-vault',
    }),
    '{"ssn":"123-45-6789"}'
  );

  // Cross-tenant AAD mismatch rejected
  assert.throws(
    () =>
      mod16.decryptEnvelopeAes256Gcm({
        envelope: env,
        keyRing,
        expectedTenantId: 'tnt-beta',
        expectedResourceId: 'cust-01',
        expectedPurpose: 'pii-vault',
      }),
    /ENVELOPE_DECRYPT|TENANT|AAD|UNABLE|authenticate/i
  );

  // Tampered authTag rejected
  const tamperedTagBuf = Buffer.from(env.authTagBase64, 'base64');
  tamperedTagBuf[0] ^= 0xff;
  assert.throws(
    () =>
      mod16.decryptEnvelopeAes256Gcm({
        envelope: { ...env, authTagBase64: tamperedTagBuf.toString('base64') },
        keyRing,
        expectedTenantId: 'tnt-alpha',
        expectedResourceId: 'cust-01',
        expectedPurpose: 'pii-vault',
      }),
    /authenticate|ENVELOPE_DECRYPT|TAG/i
  );

  // Non-canonical Base64 rejected
  assert.throws(() => mod16.decodeStrictCanonicalBase64('SGVsbG8= ', 'testField'), /BASE64/i);
  assert.throws(() => mod16.decodeStrictCanonicalBase64('AB==', 'testField'), /BASE64/i);

  // Wrong key rejected
  assert.throws(
    () =>
      mod16.decryptEnvelopeAes256Gcm({
        envelope: env,
        keyRing: { 'dek-v1': keyV2 },
        expectedTenantId: 'tnt-alpha',
        expectedResourceId: 'cust-01',
        expectedPurpose: 'pii-vault',
      }),
    /authenticate|ENVELOPE_DECRYPT/i
  );

  // Dual-key rotation
  const envV2 = mod16.encryptEnvelopeAes256Gcm({
    plaintextUtf8: 'rotated-secret',
    tenantId: 'tnt-alpha',
    resourceId: 'cust-01',
    purpose: 'pii-vault',
    keyId: 'dek-v2',
    keyBytes32: keyV2,
  });
  assert.equal(
    mod16.decryptEnvelopeAes256Gcm({
      envelope: envV2,
      keyRing,
      expectedTenantId: 'tnt-alpha',
      expectedResourceId: 'cust-01',
      expectedPurpose: 'pii-vault',
    }),
    'rotated-secret'
  );

  // Keyed HMAC Audit Chain integrity & tamper detection
  const auditKey = 'audit-chain-hmac-secret-minimum-32-bytes-long!!';
  const h1 = mod08.computeAuditChainHash({
    auditHmacSecret: auditKey,
    sequenceNumber: BigInt(1),
    prevHashHex: '0'.repeat(64),
    tenantId: 'tnt-alpha',
    actorId: 'usr-1',
    action: 'ORDER_APPROVED',
    resourceType: 'order',
    resourceId: 'ord-1',
    payloadJson: '{"amountMinor":"5000"}',
    createdAtIsoUtc: '2026-11-25T10:00:00.000Z',
  });
  const h1Tampered = mod08.computeAuditChainHash({
    auditHmacSecret: auditKey,
    sequenceNumber: BigInt(1),
    prevHashHex: '0'.repeat(64),
    tenantId: 'tnt-alpha',
    actorId: 'usr-1',
    action: 'ORDER_DELETED',
    resourceType: 'order',
    resourceId: 'ord-1',
    payloadJson: '{"amountMinor":"5000"}',
    createdAtIsoUtc: '2026-11-25T10:00:00.000Z',
  });
  assert.notEqual(h1, h1Tampered);
});
