import crypto from "crypto";
import { encrypt as hash } from "@ares/data-crypto";
import { dataDescriptors, regexMap, format } from "@ares/data-data";

const PASSWORD_DESCRIPTOR = {
  type: dataDescriptors[regexMap.password.id],
  pattern: regexMap.password.pattern,
  minLength: 8,
  maxLength: 100,
  required: true,
  parametersValidationRoles: () =>({
      password: { ...PASSWORD_DESCRIPTOR, source: (req) => req.password },
    }),
};

const ALGORITHM = "aes-256-cbc";
const IV_LENGTH = 16;
const KEY_LENGTH = 32;
const PBKDF2_ITERATIONS = 100000;
const PBKDF2_DIGEST = "sha256";
const LEGACY_SALT = "aReS-salt";
const DYNAMIC_PREFIX = "aReS:enc:v2";
const SALT_LENGTH = 16;

function validatePassword(password, passwordDescriptor = PASSWORD_DESCRIPTOR) {
  if (!passwordDescriptor) {return;}
  const req = { password };
  const validated = format(
    req,
    passwordDescriptor.parametersValidationRoles(req),
    null,
  );
  if (validated["€rror"]) {
    throw new Error(
      `Password descriptor ${passwordDescriptor.type} not supported`,
    );
  }
}

function deriveKey(password, options = {}) {
  const { passwordDescriptor = PASSWORD_DESCRIPTOR, salt = LEGACY_SALT } =
    options;
  validatePassword(password, passwordDescriptor);
  return crypto.pbkdf2Sync(
    password,
    salt,
    PBKDF2_ITERATIONS,
    KEY_LENGTH,
    PBKDF2_DIGEST,
  );
}

function isDynamicEncryptedText(value) {
  return typeof value === "string" && value.startsWith(`${DYNAMIC_PREFIX}:`);
}

function encryptTextWithKey(text, key, salt = null) {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  let encrypted = cipher.update(text, "utf8", "base64");
  encrypted += cipher.final("base64");
  if (!salt) {return `${iv.toString("base64")  }:${  encrypted}`;}
  return `${DYNAMIC_PREFIX}:${salt.toString("base64")}:${iv.toString(
    "base64",
  )}:${encrypted}`;
}

export function encryptText(text, key, options = {}) {
  return encryptTextWithKey(text, key, options?.salt ?? null);
}

function decryptLegacyText(text, key) {
  const parts = text.split(":");
  const iv = Buffer.from(parts[0], "base64");
  const encryptedText = parts[1];
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  let decrypted = decipher.update(encryptedText, "base64", "utf8");
  decrypted += decipher.final("utf8");
  return decrypted;
}

function decryptDynamicText(text, password, options = {}) {
  const [, , , saltBase64, ivBase64, encryptedText] = text.split(":");
  const salt = Buffer.from(saltBase64, "base64");
  const iv = Buffer.from(ivBase64, "base64");
  const key = deriveKey(password, { ...options, salt });
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  let decrypted = decipher.update(encryptedText, "base64", "utf8");
  decrypted += decipher.final("utf8");
  return decrypted;
}

export function decryptText(text, keyOrPassword, options = {}) {
  if (isDynamicEncryptedText(text)) {
    return decryptDynamicText(text, keyOrPassword, options);
  }
  return decryptLegacyText(text, keyOrPassword);
}

function encryptObject(obj, key, options = {}) {
  if (typeof obj !== "object" || !obj) {return obj;}
  const encryptedObj = {};
  for (const [objkey, value] of Object.entries(obj)) {
    const encryptedKey = encryptText(objkey, key, options);
    encryptedObj[encryptedKey] = encryptByKey(value, key, options);
  }
  encryptedObj["@aReS-encrypted"] = true;
  return encryptedObj;
}

function decryptObject(obj, key, options = {}) {
  if (typeof obj !== "object" || !obj) {return obj;}
  const decryptedObj = {};
  for (const [encKey, value] of Object.entries(obj)) {
    if (encKey === "@aReS-encrypted") {continue;}
    const decryptedKey = decryptByKey(encKey, key, options);
    decryptedObj[decryptedKey] = decryptByKey(value, key, options);
  }
  return decryptedObj;
}

function encryptArray(arr, key, options = {}) {
  return arr.map((item) => encryptByKey(item, key, options));
}

function decryptArray(arr, key, options = {}) {
  return arr.map((item) => decryptByKey(item, key, options));
}

export function encrypt(data, password, options = {}) {
  const salt = options?.salt ?? crypto.randomBytes(SALT_LENGTH);
  const key = deriveKey(password, { ...options, salt });
  return encryptByKey(data, key, { ...options, salt });
}

export function decrypt(data, password, options = {}) {
  const legacyKey = deriveKey(password, options);
  return decryptByKey(data, legacyKey, { ...options, password });
}

function isPrimitiveOrNonEncryptableObject(data) {
  return typeof data === "number" ||
    typeof data === "boolean" ||
    data instanceof Date ||
    data instanceof RegExp ||
    data instanceof Function;
}

function encryptByKey(data, key, options = {}) {
  if (typeof data === "string") { return encryptText(data, key, options); }
  if (Array.isArray(data)) { return encryptArray(data, key, options); }
  if (isPrimitiveOrNonEncryptableObject(data)) { return data; }
  if (typeof data === "object" && data !== null) { return encryptObject(data, key, options); }
  return data;
}

function decryptByKey(data, key, options = {}) {
  if (typeof data === "string") {
    const decryptor = isDynamicEncryptedText(data) ? options?.password ?? key : key;
    return decryptText(data, decryptor, options);
  }
  if (Array.isArray(data)) { return decryptArray(data, key, options); }
  if (isPrimitiveOrNonEncryptableObject(data)) { return data; }
  if (typeof data === "object" && data !== null) { return decryptObject(data, key, options); }
  return data;
}

/**
 * Generate a unique id using a string data
 * 
 * @param {string} baseIdentity 
 * @returns 
 */
export async function getUniqueId(baseIdentity=String(Date.now())){
	const id = await getDeviceId();
	return `${id}-${hash(baseIdentity, 'SHA256')}`;
}

let _syncUniqueIdCounter = 0;
export function getSyncUniqueId() {
  _syncUniqueIdCounter++;
  return `sync-${Date.now().toString(36)}-${_syncUniqueIdCounter.toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}

async function getNodeDeviceId(deviceTypes) {
  const type = deviceTypes.node;
  const os = await import("os");
  const interfaces = os.networkInterfaces();
  for (const name of Object.keys(interfaces)) {
    for (const iface of interfaces[name] ?? []) {
      if (!iface.internal && iface.mac !== "00:00:00:00:00:00") {
        return `${type}-${hash(iface.mac.replaceAll(":", ""), "CRC-32")}`;
      }
    }
  }
  return `${type}-${hash(os.hostname(), "CRC-32")}`;
}

async function getReactNativeDeviceId(deviceTypes) {
  try {
    const DeviceInfo = (await import("react-native-device-info")).default;
    const uniqueId = await DeviceInfo.getUniqueId();
    return `${deviceTypes.reactNative}-${hash(uniqueId.substring(0, 8), "CRC-32")}`;
  } catch {
    throw new Error("failed_getting_unique_device_id_react_native");
  }
}

function getBrowserDataString() {
  return [
    navigator?.userAgent,
    navigator?.language,
    // eslint-disable-next-line no-undef
    screen?.colorDepth,
    // eslint-disable-next-line no-undef
    `${screen?.width}x${screen?.height}`,
    new Date().getTimezoneOffset(),
    navigator.hardwareConcurrency ?? 0,
    navigator?.deviceMemory ?? 0,
  ].join("|");
}

function getBrowserDeviceId(deviceTypes) {
  let browserId = localStorage.getItem("app_device_uuid_prefix");
  if (!browserId) {
    let browserData = getBrowserDataString();
    const fingerprintHex = (hash(browserData, "sha256") >>> 0).toString(16).padStart(8, "0");
    browserData = browserData ? fingerprintHex : Math.random().toString(36).substring(2, 10);
    browserId = `${hash(deviceTypes.browser, "CRC-32")}-${hash(browserData, "CRC-32")}`;
    localStorage.setItem("app_device_uuid_prefix", browserId);
  }
  return browserId;
}

// eslint-disable-next-line require-await
export async function getDeviceId() {
  const isNode = typeof process !== "undefined" && process.versions?.node;
  const isReactNative = typeof navigator !== "undefined" && navigator.product === "ReactNative";
  // eslint-disable-next-line no-undef
  const isBrowser = typeof window !== "undefined" && typeof window.document !== "undefined";

  const deviceTypes = {
    node: hash("node", "CRC-32"),
    reactNative: hash("mobile", "CRC-32"),
    browser: hash("web", "CRC-32"),
  };

  if (isNode) { return getNodeDeviceId(deviceTypes); }
  if (isReactNative) { return getReactNativeDeviceId(deviceTypes); }
  if (isBrowser) { return getBrowserDeviceId(deviceTypes); }

  return undefined;
}
