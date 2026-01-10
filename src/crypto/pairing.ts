// src/crypto/pairing.ts

import { ensureSodium } from "./sodium";
import type { Offer, Answer } from "./types";
import { createPeerConnection, waitForIceGatheringComplete } from "./webrtc";

// --- Helpers ---
function stableStringify(obj: any) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(stableStringify).join(",")}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => JSON.stringify(k) + ":" + stableStringify(obj[k])).join(",")}}`;
}

export function encode(obj: any) {
  return btoa(unescape(encodeURIComponent(JSON.stringify(obj))));
}

export function decode<T>(s: string): T {
  return JSON.parse(decodeURIComponent(escape(atob(s))));
}

// --- Keys ---
export async function genIdentityKeypair() {
  const sodium = await ensureSodium();
  const kp = sodium.crypto_sign_keypair();
  return {
    idPub_b64: sodium.to_base64(kp.publicKey),
    idSec: kp.privateKey,
  };
}

export async function genEphemeralKeypair() {
  const sodium = await ensureSodium();
  const sk = sodium.randombytes_buf(32);
  const pk = sodium.crypto_scalarmult_base(sk);
  return {
    ephPub_b64: sodium.to_base64(pk),
    ephSec: sk,
  };
}

export async function deriveSharedSecret(myEphSec: Uint8Array, theirEphPub_b64: string): Promise<Uint8Array> {
  const sodium = await ensureSodium();
  const theirPk = sodium.from_base64(theirEphPub_b64);
  return sodium.crypto_scalarmult(myEphSec, theirPk);
}

// --- Hashing ---
export async function hashOffer(offer: Offer): Promise<Uint8Array> {
  const sodium = await ensureSodium();
  // 為了計算 hash，我們只取 Offer 中「加密相關」的欄位，忽略 SDP (因為 SDP 可能會變且很大)
  // 但為了安全，若 SDP 被竄改，連線會失敗，所以這裡只驗證金鑰交換部分即可
  // *更嚴謹的做法是把 SDP 也納入 hash，但會增加複雜度，MVP 先鎖定金鑰*
  const { sdp, ...cryptoPart } = offer; 
  const bytes = sodium.from_string(stableStringify(cryptoPart));
  return sodium.crypto_generichash(32, bytes);
}

export async function transcriptHash(offer: Offer, answer: Answer): Promise<Uint8Array> {
  const sodium = await ensureSodium();
  // 同樣只對加密參數做雜湊，確保金鑰交換未被竄改
  const { sdp: sdpO, ...offerCrypto } = offer;
  const { sdp: sdpA, ...answerCrypto } = answer;
  
  const bytes = sodium.from_string(stableStringify({ offer: offerCrypto, answer: answerCrypto }));
  return sodium.crypto_generichash(32, bytes);
}

// --- Pairing with WebRTC ---

export async function makeOffer(idPub_b64: string, ephPub_b64: string): Promise<Offer> {
  // 舊版函式保留，避免型別錯誤，但我們主要用下面的 WebRTC 版本
  const sodium = await ensureSodium();
  const nonce = sodium.randombytes_buf(16);
  return {
    v: 1, idPub: idPub_b64, ephPub: ephPub_b64, nonce: sodium.to_base64(nonce), sdp: ""
  };
}

// ✅ 新增：產生 Offer 並附帶 WebRTC SDP
export async function makeOfferWithWebRTC(
  idPub_b64: string,
  ephPub_b64: string
): Promise<{ offerJson: Offer; pc: RTCPeerConnection; dc: RTCDataChannel }> {
  const sodium = await ensureSodium();
  const nonce = sodium.randombytes_buf(16);

  // 1. 建立 WebRTC
  const pc = createPeerConnection();
  // 2. 建立 Data Channel (ordered: true 保證訊息順序)
  const dc = pc.createDataChannel("nexus-chat", { ordered: true });

  // 3. 建立 Offer SDP
  const offerDesc = await pc.createOffer();
  await pc.setLocalDescription(offerDesc);

  // 4. 等待 ICE 收集 (確保穿透資訊完整)
  const fullOfferDesc = await waitForIceGatheringComplete(pc);

  const offerJson: Offer = {
    v: 1,
    idPub: idPub_b64,
    ephPub: ephPub_b64,
    nonce: sodium.to_base64(nonce),
    sdp: JSON.stringify(fullOfferDesc), // 把 SDP 塞進去
  };

  return { offerJson, pc, dc };
}

export async function makeAnswer(idPub_b64: string, ephPub_b64: string, offer: Offer): Promise<Answer> {
   // 舊版保留
   const sodium = await ensureSodium();
   const nonce = sodium.randombytes_buf(16);
   const h = await hashOffer(offer);
   return {
     v: 1, idPub: idPub_b64, ephPub: ephPub_b64, nonce: sodium.to_base64(nonce), offerHash: sodium.to_base64(h), sdp: ""
   };
}

// ✅ 新增：產生 Answer 並處理 WebRTC 連線
export async function makeAnswerWithWebRTC(
  idPub_b64: string,
  ephPub_b64: string,
  offer: Offer
): Promise<{ answerJson: Answer; pc: RTCPeerConnection }> {
  const sodium = await ensureSodium();
  const nonce = sodium.randombytes_buf(16);
  const offerHashBytes = await hashOffer(offer);

  // 1. 建立 WebRTC
  const pc = createPeerConnection();

  // 2. 設定對方的 SDP
  if (offer.sdp) {
    const remoteDesc = JSON.parse(offer.sdp);
    await pc.setRemoteDescription(remoteDesc);
  }

  // 3. 建立 Answer SDP
  const answerDesc = await pc.createAnswer();
  await pc.setLocalDescription(answerDesc);

  // 4. 等待 ICE
  const fullAnswerDesc = await waitForIceGatheringComplete(pc);

  const answerJson: Answer = {
    v: 1,
    idPub: idPub_b64,
    ephPub: ephPub_b64,
    nonce: sodium.to_base64(nonce),
    offerHash: sodium.to_base64(offerHashBytes),
    sdp: JSON.stringify(fullAnswerDesc),
  };

  return { answerJson, pc };
}
// src/crypto/pairing.ts 的最下方加入

// 加密訊息
export async function encryptMessage(sharedKey: Uint8Array, plaintext: string) {
  const sodium = await ensureSodium();
  const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const msgBytes = sodium.from_string(plaintext);
  
  const ciphertext = sodium.crypto_secretbox_easy(msgBytes, nonce, sharedKey);
  
  return {
    ciphertext: sodium.to_base64(ciphertext),
    nonce: sodium.to_base64(nonce)
  };
}

// 解密訊息
export async function decryptMessage(sharedKey: Uint8Array, ciphertextB64: string, nonceB64: string) {
  const sodium = await ensureSodium();
  const ciphertext = sodium.from_base64(ciphertextB64);
  const nonce = sodium.from_base64(nonceB64);
  
  try {
    const decrypted = sodium.crypto_secretbox_open_easy(ciphertext, nonce, sharedKey);
    return sodium.to_string(decrypted);
  } catch (e) {
    return null; // 解密失敗 (可能是金鑰不對或訊息被竄改)
  }
}