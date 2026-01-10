// src/crypto/types.ts

export type Offer = {
  v: 1;
  idPub: string;  // base64 (Identity Key Public)
  ephPub: string; // base64 (Ephemeral Key Public for E2EE)
  nonce: string;  // base64
  sdp: string;    // 新增: WebRTC SDP Offer (JSON string or base64)
};

export type Answer = {
  v: 1;
  idPub: string;  // base64
  ephPub: string; // base64
  nonce: string;  // base64
  offerHash: string; // base64
  sdp: string;    // 新增: WebRTC SDP Answer
};

export type MessagePayload = {
  timestamp: number;
  text: string;
};

export type EncryptedPacket = {
  ciphertext: string; // base64
  nonce: string;      // base64
};