import { ensureSodium } from "./sodium";

export async function fingerprintOfIdPub(idPub_b64: string): Promise<string> {
  const sodium = await ensureSodium();
  const bytes = sodium.from_base64(idPub_b64);
  const h = sodium.crypto_generichash(16, bytes);
  const hex = [...h].map(b => b.toString(16).padStart(2, "0")).join("");
  return hex.match(/.{1,4}/g)?.join(" ") ?? hex;
}
