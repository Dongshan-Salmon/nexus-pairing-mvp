// src/crypto/webrtc.ts

// 這裡使用 Google 的公共 STUN 伺服器 (這是標準做法，不涉及隱私數據，只用來穿透 NAT)
const iceServers = {
  iceServers: [{ urls: "stun:stun.l.google.com:19302" }],
};

export function createPeerConnection() {
  const pc = new RTCPeerConnection(iceServers);
  return pc;
}

// 輔助函式：等待 ICE Candidate 收集完成 (為了簡化 Copy-Paste，我們一次打包所有路徑)
export function waitForIceGatheringComplete(pc: RTCPeerConnection): Promise<RTCSessionDescriptionInit> {
  return new Promise((resolve) => {
    if (pc.iceGatheringState === "complete") {
      resolve(pc.localDescription!);
    } else {
      const checkState = () => {
        if (pc.iceGatheringState === "complete") {
          pc.removeEventListener("icegatheringstatechange", checkState);
          resolve(pc.localDescription!);
        }
      };
      pc.addEventListener("icegatheringstatechange", checkState);
    }
  });
}