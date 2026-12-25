/** Collecting a certificate with an invitation code: key and CSR generation in the browser, PKCS#12 packaging. */
import {request} from "../api/client";
import type {Enrollment, RedeemInit} from "../api/types";

type KeyAlgorithm = (RsaHashedKeyGenParams & { saltLength: number })
    | (EcKeyGenParams & { hash: string })
    | { name: "Ed25519" };

interface TinyPKICSR {
    exportKeyDERB64(key: CryptoKey): Promise<string>;
    generateCSR(options: {
        subjectName: { CN: string[] }[];
        subjectAltNames: string[];
        keys: CryptoKeyPair;
        algorithm: KeyAlgorithm;
    }): Promise<string>;
    generatePKCS12(options: {
        algorithm: KeyAlgorithm;
        certChainPEM: string;
        privKeyDERB64: string;
        pkcs12Password: string;
        pkcs12Algorithm: "3des";
    }): Promise<string>;
}

declare global {
    interface Window {
        TinyPKICSR?: TinyPKICSR;
    }
}

/*
 * tinypki-csr library: client-side CSR and PKCS#12 generator
 *
 * Source code: https://github.com/icedevml/tinypki-csr/releases/tag/v3.0.0
 * Build attestation: https://github.com/icedevml/tinypki-csr/attestations/86798223
 */
const LIBRARY_URL = "/vendor/tinypki-csr/v3.0.0/tinypki-csr.js";
// two hashes, one for LF line endings and the other for CRLF
const LIBRARY_INTEGRITY = "sha256-yyB8p/intPVfIQJdNTELg5TCfaJjZdMCGb3Pt64eUzU= "
    + "sha256-8dmvFmFfJcef1AgyVCTpbPfX++Qgo/o5pMOHf5E3Mxg=";

let library: Promise<TinyPKICSR> | null = null;

function loadLibrary(): Promise<TinyPKICSR> {
    library ??= new Promise<TinyPKICSR>((resolve, reject) => {
        const script = document.createElement("script");
        script.src = LIBRARY_URL;
        script.integrity = LIBRARY_INTEGRITY;
        script.crossOrigin = "anonymous";
        script.onload = () => window.TinyPKICSR
            ? resolve(window.TinyPKICSR)
            : reject(new Error("The certificate library didn't initialize."));
        script.onerror = () => {
            // let the next attempt load it again
            library = null;
            script.remove();
            reject(new Error("Unable to load the certificate library."));
        };
        document.head.append(script);
    });

    return library;
}

const HASH_DIGEST_SIZE: Record<string, number> = {"SHA-256": 32, "SHA-384": 48, "SHA-512": 64};

/** "ECDSA/P-256/SHA-256" -> parameters for Web Crypto */
export function parseKeyAlgorithm(value: string): KeyAlgorithm {
    const [name, size, hash] = value.split("/");

    switch (name) {
        case "RSASSA-PKCS1-v1_5":
        case "RSA-PSS":
            if (!(hash in HASH_DIGEST_SIZE)) {
                throw new Error(`Unsupported hash: ${hash}`);
            }

            return {
                name,
                modulusLength: parseInt(size, 10),
                hash,
                publicExponent: new Uint8Array([0x01, 0x00, 0x01]), // 65537
                saltLength: HASH_DIGEST_SIZE[hash],
            };
        case "ECDSA":
            return {name, namedCurve: size, hash};
        case "Ed25519":
            return {name};
        default:
            throw new Error(`Unsupported key algorithm: ${value}`);
    }
}

export function generatePKCS12Password(): string {
    const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
    let result = "";

    while (result.length < 12) {
        const [byte] = crypto.getRandomValues(new Uint8Array(1));

        // 252 = floor(256/36)*36, discard values that cause bias
        if (byte < 252) {
            result += chars[byte % 36];
        }
    }

    return result;
}

/**
 * Minimal check that the Web Crypto API exists and works: in some obscure Chromium-based browsers it's there, but
 * does nothing.
 */
export function checkWebCrypto(): void {
    if (!window.crypto?.getRandomValues || !window.crypto.subtle?.generateKey) {
        throw new Error("This browser doesn't provide the Web Crypto API (or the page wasn't opened over HTTPS).");
    }

    if (crypto.getRandomValues(new Uint8Array(16)).every((byte) => byte === 0)) {
        throw new Error("This browser's random number generator doesn't work.");
    }
}

/** What the user types or pastes -> XXXX-XXXX-XXXX-XXXX-XXXX (as far as it's complete) */
export function normalizeRedeemCode(value: string): string {
    const chars = value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 20);
    return chars.match(/.{1,4}/g)?.join("-") ?? "";
}

export const initRedeem = (code: string) =>
    request<RedeemInit>("POST", "/public/api/redeem/init", {redeem_code: code});

const REDEEM = "/public/api/redeem";

export const getEnrollment = () => request<Enrollment>("GET", `${REDEEM}/session`);
export const endEnrollment = () => request<void>("DELETE", `${REDEEM}/session`);
/** Ways to get a certificate: signing in with one of the providers, and invitations unless they're turned off. */
export interface RedeemOptions {
    providers: string[];
    invitations: boolean;
}

export const getRedeemOptions = () => request<RedeemOptions>("GET", `${REDEEM}/providers`);
export const sendCode = (step: string) => request<void>("POST", `${REDEEM}/send-code`, {step});
export const verifyCode = (step: string, code: string) => request<void>("POST", `${REDEEM}/verify-code`, {step, code});
/** Once there's nothing left to be confirmed. */
export const startRedeem = (blueprint?: string) => request<RedeemInit>("POST", `${REDEEM}/start`, {blueprint});

/** Where the browser goes to sign in; without a provider, for the invitation that is being redeemed. */
export function signInUrl(provider: string | null, chooseAccount = false): string {
    const query = new URLSearchParams();

    if (provider !== null) {
        query.set("provider", provider);
    }

    if (chooseAccount) {
        query.set("choose_account", "true");
    }

    return `${REDEEM}/sign-in?${query}`;
}

export interface IssuedBundle {
    pkcs12B64: string;
    password: string;
}

async function redeemClientSide({token, requirements}: RedeemInit): Promise<IssuedBundle> {
    checkWebCrypto();

    const lib = await loadLibrary();
    const algorithm = parseKeyAlgorithm(requirements.key_algorithm);
    const keys = await crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]) as CryptoKeyPair;
    const privKeyDERB64 = await lib.exportKeyDERB64(keys.privateKey);

    const csr = await lib.generateCSR({
        subjectName: requirements.cn ? [{CN: [requirements.cn]}] : [],
        subjectAltNames: requirements.sans,
        keys,
        algorithm,
    });

    const {certChain} = await request<{ certChain: string }>("POST", "/public/api/redeem/client-side", {token, csr});
    const password = generatePKCS12Password();

    const pkcs12B64 = await lib.generatePKCS12({
        algorithm,
        certChainPEM: certChain,
        privKeyDERB64,
        pkcs12Password: password,
        pkcs12Algorithm: "3des",
    });

    return {pkcs12B64, password};
}

async function redeemServerSide({token, pkcs12_password}: RedeemInit): Promise<IssuedBundle> {
    if (!pkcs12_password) {
        throw new Error("The server didn't provide the password of the certificate file.");
    }

    const {pkcs12B64} = await request<{ pkcs12B64: string }>("POST", "/public/api/redeem/server-side", {token});
    return {pkcs12B64, password: pkcs12_password};
}

export const redeem = (init: RedeemInit): Promise<IssuedBundle> =>
    init.requirements.keygen_flow === "CLIENT_SIDE" ? redeemClientSide(init) : redeemServerSide(init);

export function downloadFile(content: BlobPart, type: string, name: string): void {
    const url = URL.createObjectURL(new Blob([content], {type}));
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    // the download has to start before the URL goes away
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

const DOWNLOADED_KEY = "tinypki-certificate-downloaded";

export function downloadBundle({pkcs12B64}: IssuedBundle): void {
    downloadFile(Uint8Array.from(atob(pkcs12B64), (c) => c.charCodeAt(0)), "application/x-pkcs12", "bundle.p12");

    try {
        localStorage.setItem(DOWNLOADED_KEY, "true");
    } catch {
        // storage is blocked: only the hint in the panel is lost
    }
}

/** Whether a certificate has been downloaded in this browser. */
export function hasDownloadedCertificate(): boolean {
    try {
        return localStorage.getItem(DOWNLOADED_KEY) !== null;
    } catch {
        return false;
    }
}
