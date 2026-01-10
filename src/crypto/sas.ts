import { ensureSodium } from "./sodium";

export async function computeSAS(sharedSecret: Uint8Array, transcriptHash: Uint8Array): Promise<string> {
  const sodium = await ensureSodium();
  const key = sodium.crypto_generichash(32, sharedSecret);
  const mac = sodium.crypto_auth(transcriptHash, key);
  const v = (mac[0] << 24) | (mac[1] << 16) | (mac[2] << 8) | mac[3];
  const n = (v >>> 0) % 1_000_000;
  return n.toString().padStart(6, "0");
}
