/**
 * Best-effort X.509 / PKCS#7 certificate parsing for APK signature files
 * (META-INF/*.RSA / *.DSA / *.EC).
 *
 * We don't aim for a complete ASN.1 parser. We:
 *   1. Find the first inner X.509 certificate by locating the largest SEQUENCE
 *      inside the SignedData → certificates [0] structure.
 *   2. Hash that DER blob (SHA-256 / SHA-1) for the cert fingerprints.
 *   3. Extract the subject DN by scanning the cert for known DN component
 *      OIDs (CN, O, OU, L, ST, C) and reading the following printable string.
 *   4. Extract validity (UTCTime) and serial number heuristically.
 */

import { sha1, sha256, toColonHex, toHex } from "./hashes";

interface ASN1 {
  tag: number;
  off: number;
  contentOff: number;
  length: number;
  end: number;
}

function readLen(buf: Uint8Array, off: number): { len: number; next: number } {
  const b = buf[off];
  if (b < 0x80) return { len: b, next: off + 1 };
  const n = b & 0x7f;
  let len = 0;
  for (let i = 0; i < n; i++) len = (len << 8) | buf[off + 1 + i];
  return { len, next: off + 1 + n };
}

function readTLV(buf: Uint8Array, off: number): ASN1 {
  const tag = buf[off];
  const { len, next } = readLen(buf, off + 1);
  return { tag, off, contentOff: next, length: len, end: next + len };
}

function* iterChildren(buf: Uint8Array, parent: ASN1): Generator<ASN1> {
  let p = parent.contentOff;
  while (p < parent.end) {
    const t = readTLV(buf, p);
    yield t;
    p = t.end;
  }
}

const OID_CN = bytes([0x55, 0x04, 0x03]);
const OID_O = bytes([0x55, 0x04, 0x0a]);
const OID_OU = bytes([0x55, 0x04, 0x0b]);
const OID_L = bytes([0x55, 0x04, 0x07]);
const OID_ST = bytes([0x55, 0x04, 0x08]);
const OID_C = bytes([0x55, 0x04, 0x06]);

function bytes(arr: number[]): Uint8Array {
  return new Uint8Array(arr);
}

function eq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function decodeText(buf: Uint8Array, off: number, len: number): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(buf.subarray(off, off + len));
}

/** Find every X.509 certificate within an arbitrary DER blob.
 *  Heuristic: locate a SEQUENCE whose first child is also a SEQUENCE
 *  (TBSCertificate) that itself begins with [0] (version) and INTEGER serial. */
function findCertificates(buf: Uint8Array): ASN1[] {
  const certs: ASN1[] = [];
  const seen = new Set<number>();
  const scan = (parent: ASN1) => {
    if (parent.tag !== 0x30 && parent.tag !== 0x31 && (parent.tag & 0xa0) !== 0xa0) return;
    if (parent.length < 100) return;
    if (seen.has(parent.off)) return;
    seen.add(parent.off);

    // Heuristic: a Certificate is SEQUENCE { TBSCertificate(SEQ), SIG_ALG(SEQ), SIG(BITSTRING) }
    if (parent.tag === 0x30) {
      // Get first child.
      const it = iterChildren(buf, parent);
      const a = it.next();
      const b = it.next();
      const c = it.next();
      if (
        !a.done && !b.done && !c.done &&
        a.value.tag === 0x30 &&
        b.value.tag === 0x30 &&
        c.value.tag === 0x03 &&
        a.value.length > 50
      ) {
        certs.push(parent);
        return;
      }
    }

    if (parent.tag === 0x30 || parent.tag === 0x31 || (parent.tag & 0x20) === 0x20) {
      try {
        for (const c of iterChildren(buf, parent)) scan(c);
      } catch {
        /* truncated */
      }
    }
  };

  try {
    const top = readTLV(buf, 0);
    scan(top);
  } catch {
    /* ignore */
  }
  return certs;
}

function extractDN(buf: Uint8Array, name: ASN1): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rdn of iterChildren(buf, name)) {
    // rdn is SET { SEQUENCE { OID, value } }
    for (const ava of iterChildren(buf, rdn)) {
      const it = iterChildren(buf, ava);
      const oid = it.next();
      const val = it.next();
      if (oid.done || val.done) continue;
      if (oid.value.tag !== 0x06) continue;
      const oidBytes = buf.subarray(oid.value.contentOff, oid.value.end);
      const text = decodeText(buf, val.value.contentOff, val.value.length);
      let key = "";
      if (eq(oidBytes, OID_CN)) key = "cn";
      else if (eq(oidBytes, OID_O)) key = "o";
      else if (eq(oidBytes, OID_OU)) key = "ou";
      else if (eq(oidBytes, OID_L)) key = "l";
      else if (eq(oidBytes, OID_ST)) key = "st";
      else if (eq(oidBytes, OID_C)) key = "c";
      if (key) out[key] = text;
    }
  }
  return out;
}

function parseUtcOrGeneralizedTime(s: string): string {
  // UTCTime "YYMMDDhhmmssZ"; GeneralizedTime "YYYYMMDDhhmmssZ".
  const trimmed = s.replace(/Z$/, "");
  if (/^\d{12}$/.test(trimmed) || /^\d{12}Z?$/.test(trimmed)) {
    const yy = parseInt(trimmed.slice(0, 2), 10);
    const yyyy = yy < 50 ? 2000 + yy : 1900 + yy;
    return `${yyyy}-${trimmed.slice(2, 4)}-${trimmed.slice(4, 6)}`;
  }
  if (/^\d{14}/.test(trimmed)) {
    return `${trimmed.slice(0, 4)}-${trimmed.slice(4, 6)}-${trimmed.slice(6, 8)}`;
  }
  return s;
}

export interface ParsedCert {
  certDer: Uint8Array;
  subject: Record<string, string>;
  issuer: Record<string, string>;
  serialNumber: string;
  validFrom: string;
  validUntil: string;
  sigAlgorithm: string;
  keyAlgorithm: string;
  certSha256: string;
  certSha1: string;
  fingerprintShort: string;
}

// A few common OIDs.
const OID_SIG_ALGS: Record<string, string> = {
  "2a864886f70d01010b": "SHA256withRSA",
  "2a864886f70d01010c": "SHA384withRSA",
  "2a864886f70d01010d": "SHA512withRSA",
  "2a864886f70d010105": "SHA1withRSA",
  "2a8648ce3d040302": "SHA256withECDSA",
  "2a8648ce3d040303": "SHA384withECDSA",
};
const OID_KEY_ALGS: Record<string, string> = {
  "2a864886f70d010101": "RSA",
  "2a8648ce3d0201": "EC",
  "2a8648ce380401": "DSA",
};

function oidHex(buf: Uint8Array, o: ASN1): string {
  return toHex(buf.subarray(o.contentOff, o.end));
}

export async function parseSignatureBlock(buf: Uint8Array): Promise<ParsedCert | null> {
  const certs = findCertificates(buf);
  if (!certs.length) return null;
  // Pick the first cert (signer cert).
  const cert = certs[0];
  const certDer = buf.slice(cert.off, cert.end);

  const certSha256 = await sha256(certDer);
  const certSha1Hex = await sha1(certDer);
  const certSha1Bytes = hexToBytes(certSha1Hex);
  const fingerprintShort = toColonHex(certSha1Bytes.subarray(0, 8));

  // Drill into Certificate → TBSCertificate
  const itTop = iterChildren(buf, cert);
  const tbs = itTop.next().value as ASN1;
  const sigAlgSeq = itTop.next().value as ASN1;

  // sig algorithm OID
  let sigAlgorithm = "unknown";
  try {
    const sigOid = iterChildren(buf, sigAlgSeq).next().value as ASN1;
    sigAlgorithm = OID_SIG_ALGS[oidHex(buf, sigOid)] || oidHex(buf, sigOid);
  } catch {
    /* ignore */
  }

  // TBSCertificate fields:
  //   [0] version (optional), INTEGER serial, AlgorithmIdentifier, Name issuer,
  //   Validity { UTCTime, UTCTime }, Name subject, SubjectPublicKeyInfo, ...
  const tbsIt = iterChildren(buf, tbs);
  let next = tbsIt.next();
  let serialItem: ASN1;
  // Skip optional [0] version
  if (!next.done && (next.value.tag & 0xa0) === 0xa0) {
    next = tbsIt.next();
  }
  serialItem = next.value as ASN1;
  const serialHex = toHex(buf.subarray(serialItem.contentOff, serialItem.end));
  next = tbsIt.next(); // sig alg
  next = tbsIt.next(); // issuer
  const issuer = extractDN(buf, next.value as ASN1);
  next = tbsIt.next(); // validity
  const validity = next.value as ASN1;
  const valIt = iterChildren(buf, validity);
  const notBefore = valIt.next().value as ASN1;
  const notAfter = valIt.next().value as ASN1;
  const validFrom = parseUtcOrGeneralizedTime(
    decodeText(buf, notBefore.contentOff, notBefore.length),
  );
  const validUntil = parseUtcOrGeneralizedTime(
    decodeText(buf, notAfter.contentOff, notAfter.length),
  );
  next = tbsIt.next(); // subject
  const subject = extractDN(buf, next.value as ASN1);
  next = tbsIt.next(); // SPKI
  let keyAlgorithm = "unknown";
  let keyBitSize = 0;
  try {
    const spki = next.value as ASN1;
    const spkiIt = iterChildren(buf, spki);
    const algSeq = spkiIt.next().value as ASN1;
    const algOid = iterChildren(buf, algSeq).next().value as ASN1;
    const keyOidHex = oidHex(buf, algOid);
    keyAlgorithm = OID_KEY_ALGS[keyOidHex] || keyOidHex;
    // Approximate bit size from the BIT STRING length.
    const bitString = spkiIt.next().value as ASN1;
    keyBitSize = Math.max(0, (bitString.length - 1) * 8);
  } catch {
    /* ignore */
  }
  const keyLabel =
    keyAlgorithm === "RSA"
      ? `RSA ${roundKeySize(keyBitSize)}`
      : keyAlgorithm;

  return {
    certDer,
    subject,
    issuer,
    serialNumber: "0x" + serialHex.replace(/^0+/, "").padStart(2, "0"),
    validFrom,
    validUntil,
    sigAlgorithm,
    keyAlgorithm: keyLabel,
    certSha256,
    certSha1: certSha1Hex,
    fingerprintShort,
  };
}

function roundKeySize(approxBits: number): number {
  // SPKI bit string has wrappers; round to common RSA sizes.
  for (const candidate of [1024, 2048, 3072, 4096, 8192]) {
    if (approxBits >= candidate - 64 && approxBits <= candidate + 256) return candidate;
  }
  return approxBits;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
