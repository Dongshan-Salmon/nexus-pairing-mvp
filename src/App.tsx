import { useEffect, useState } from "react";
import QRCode from "qrcode";
import {
  decode,
  encode,
  genEphemeralKeypair,
  genIdentityKeypair,
  makeAnswerWithWebRTC,
  makeOfferWithWebRTC,
  deriveSharedSecret,
  transcriptHash,
  encryptMessage, // 新增
  decryptMessage, // 新增
} from "./crypto/pairing";
import { computeSAS } from "./crypto/sas";
import { fingerprintOfIdPub } from "./crypto/fingerprint";
import type { Offer, Answer } from "./crypto/types";

const THEMES = {
  light: {
    bg: "#ffffff",
    text: "#1f2937",
    border: "#e5e7eb",
    panelBg: "#ffffff",
    chatBg: "#f3f4f6",
    inputBg: "#f9fafb",
    inputText: "#000000",
    peerBubble: "#ffffff",
    peerText: "#1f2937",
    myBubble: "#059669",
    myText: "#ffffff",
  },
  dark: {
    bg: "#111827",
    text: "#f3f4f6",
    border: "#374151",
    panelBg: "#1f2937",
    chatBg: "#111827",
    inputBg: "#374151",
    inputText: "#ffffff",
    peerBubble: "#374151",
    peerText: "#f3f4f6",
    myBubble: "#059669",
    myText: "#ffffff",
  }
};

export default function App() {
  const [mode, setMode] = useState<"A" | "B">("A");
  const [theme, setTheme] = useState<"light" | "dark">("light");

  // WebRTC States
  const [pc, setPc] = useState<RTCPeerConnection | null>(null);
  const [dc, setDc] = useState<RTCDataChannel | null>(null);
  const [isConnected, setIsConnected] = useState(false);
  const [chatLog, setChatLog] = useState<string[]>([]);
  const [msgInput, setMsgInput] = useState("");

  // Crypto Keys
  const [idPub, setIdPub] = useState("");
  const [idFp, setIdFp] = useState("");
  const [ephPub, setEphPub] = useState("");
  const [ephSec, setEphSec] = useState<Uint8Array | null>(null);
  const [sharedKey, setSharedKey] = useState<Uint8Array | null>(null); // ✅ 新增：儲存共享金鑰

  // Pairing Flow
  const [offer, setOffer] = useState<Offer | null>(null);
  const [offerCode, setOfferCode] = useState("");
  const [offerQR, setOfferQR] = useState("");

  const [inputOfferCode, setInputOfferCode] = useState("");
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [answerCode, setAnswerCode] = useState("");
  const [answerQR, setAnswerQR] = useState("");

  const [inputAnswerCode, setInputAnswerCode] = useState("");
  const [sas, setSas] = useState("");

  // Trust / Pinning
  const [peerFp, setPeerFp] = useState<string>("");
  const [pinnedPeerFp, setPinnedPeerFp] = useState<string>("");
  const [verified, setVerified] = useState(false);
  const [keyChanged, setKeyChanged] = useState(false);

  const [status, setStatus] = useState<string>("");
  const colors = THEMES[theme];

  // Init
  useEffect(() => {
    const pinned = localStorage.getItem("pinned_peer_fp") || "";
    setPinnedPeerFp(pinned);
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      setTheme("dark");
    }
    (async () => {
      const id = await genIdentityKeypair();
      setIdPub(id.idPub_b64);
      setIdFp(await fingerprintOfIdPub(id.idPub_b64));
      const eph = await genEphemeralKeypair();
      setEphPub(eph.ephPub_b64);
      setEphSec(eph.ephSec);
    })();
  }, []);

  useEffect(() => {
    if (!peerFp) return;
    if (!pinnedPeerFp) {
      setKeyChanged(false);
      return;
    }
    if (pinnedPeerFp !== peerFp) {
      setKeyChanged(true);
      setVerified(false);
    } else {
      setKeyChanged(false);
      setVerified(true);
    }
  }, [peerFp, pinnedPeerFp]);

  // ✅ 監聽 SharedKey 變化，若連線已建立，設置接收監聽
  useEffect(() => {
    if (dc && sharedKey) {
      dc.onmessage = async (e) => {
        try {
          // 嘗試解析 JSON 格式的加密封包
          const packet = JSON.parse(e.data);
          if (packet.ciphertext && packet.nonce) {
            const plaintext = await decryptMessage(sharedKey, packet.ciphertext, packet.nonce);
            if (plaintext) {
              setChatLog((prev) => [...prev, `對方: ${plaintext}`]);
            } else {
              setChatLog((prev) => [...prev, `系統: ⚠️ 解密失敗 (金鑰不符或訊息被竄改)`]);
            }
          } else {
            // 相容舊版或明文
            setChatLog((prev) => [...prev, `對方: ${e.data}`]);
          }
        } catch {
          // 非 JSON 格式，視為明文
          setChatLog((prev) => [...prev, `對方: ${e.data}`]);
        }
      };
    }
  }, [dc, sharedKey]);

  function toggleTheme() {
    setTheme(prev => prev === "light" ? "dark" : "light");
  }

  function resetSession(keepPinned = true) {
    if (pc) pc.close();
    if (dc) dc.close();
    setPc(null);
    setDc(null);
    setIsConnected(false);
    setChatLog([]);
    setSharedKey(null); // 清除金鑰

    setOffer(null);
    setOfferCode("");
    setOfferQR("");
    setInputOfferCode("");
    setAnswer(null);
    setAnswerCode("");
    setAnswerQR("");
    setInputAnswerCode("");
    setSas("");
    setPeerFp("");
    setKeyChanged(false);
    setStatus("");
    setVerified(false);

    if (!keepPinned) {
      localStorage.removeItem("pinned_peer_fp");
      setPinnedPeerFp("");
    }
  }

  function confirmVerified() {
    if (!peerFp) {
      setStatus("尚未取得對方指紋，請先完成 SAS 計算。");
      return;
    }
    localStorage.setItem("pinned_peer_fp", peerFp);
    setPinnedPeerFp(peerFp);
    setVerified(true);
    setKeyChanged(false);
    setStatus("✅ 已釘選對方指紋（Pinned）。");
  }

  function unpin() {
    localStorage.removeItem("pinned_peer_fp");
    setPinnedPeerFp("");
    setVerified(false);
    setKeyChanged(false);
    setStatus("已解除釘選。");
  }

  async function createOffer() {
    try {
      setStatus("正在建立 Offer 與 WebRTC 通道...");
      if (!idPub || !ephPub) return;
      const { offerJson, pc, dc } = await makeOfferWithWebRTC(idPub, ephPub);
      
      setPc(pc);
      setDc(dc);
      
      dc.onopen = () => { setIsConnected(true); setStatus("P2P 通道已建立！等待加密金鑰..."); };
      dc.onclose = () => setIsConnected(false);
      // onmessage will be set when sharedKey is ready

      setOffer(offerJson);
      const code = encode(offerJson);
      setOfferCode(code);
      setOfferQR(await QRCode.toDataURL(code));
      setStatus("Offer 已產生，請傳送給 B。");
    } catch (e: any) {
      setStatus(`產生 Offer 失敗：${String(e?.message || e)}`);
    }
  }

  async function importOfferAndCreateAnswer() {
    try {
      setStatus("正在處理 Offer 並建立連線...");
      if (!idPub || !ephPub || !ephSec) return;
      const raw = inputOfferCode.trim();
      if (!raw) { setStatus("請先貼上 Offer Code。"); return; }

      const o = decode<Offer>(raw);
      setOffer(o);

      const { answerJson, pc } = await makeAnswerWithWebRTC(idPub, ephPub, o);
      setPc(pc);
      // B 端是被動接收 channel，所以要在 ondatachannel 抓
      pc.ondatachannel = (e) => {
        const channel = e.channel;
        setDc(channel);
        channel.onopen = () => { setIsConnected(true); setStatus("P2P 通道已建立！等待加密金鑰..."); };
        channel.onclose = () => setIsConnected(false);
      };

      setAnswer(answerJson);
      const code = encode(answerJson);
      setAnswerCode(code);
      setAnswerQR(await QRCode.toDataURL(code));

      // ✅ 計算並儲存 Shared Key
      const shared = await deriveSharedSecret(ephSec, o.ephPub);
      setSharedKey(shared);

      const th = await transcriptHash(o, answerJson);
      setSas(await computeSAS(shared, th));

      const fp = await fingerprintOfIdPub(o.idPub);
      setPeerFp(fp);
      setStatus("Answer 已產生，請傳回給 A。");
    } catch (e: any) {
      setStatus(`匯入 Offer / 產生 Answer 失敗：${String(e?.message || e)}`);
    }
  }

  async function importAnswerAndComputeSAS() {
    try {
      setStatus("正在完成連線握手...");
      if (!offer || !ephSec || !pc) { setStatus("狀態錯誤：請先產生 Offer。"); return; }
      const raw = inputAnswerCode.trim();
      if (!raw) { setStatus("請先貼上 Answer Code。"); return; }

      const a = decode<Answer>(raw);
      setAnswer(a);

      if (a.sdp) {
        const remoteDesc = JSON.parse(a.sdp);
        await pc.setRemoteDescription(remoteDesc);
      }

      // ✅ 計算並儲存 Shared Key
      const shared = await deriveSharedSecret(ephSec, a.ephPub);
      setSharedKey(shared);

      const th = await transcriptHash(offer, a);
      setSas(await computeSAS(shared, th));

      const fp = await fingerprintOfIdPub(a.idPub);
      setPeerFp(fp);
    } catch (e: any) {
      setStatus(`匯入 Answer / 計算 SAS 失敗：${String(e?.message || e)}`);
    }
  }

  async function sendMessage() {
    if (!dc || dc.readyState !== "open" || !msgInput) return;
    try {
      // ✅ 加密傳送邏輯
      if (sharedKey) {
        const encrypted = await encryptMessage(sharedKey, msgInput);
        dc.send(JSON.stringify(encrypted));
        // console.log("Sent ciphertext:", encrypted.ciphertext); // 可用於 Demo
      } else {
        // Fallback (理論上不應發生)
        dc.send(msgInput);
      }
      
      setChatLog((prev) => [...prev, `我: ${msgInput}`]);
      setMsgInput("");
    } catch (e) {
      console.error("Send failed", e);
      setStatus("發送失敗");
    }
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setStatus("已複製到剪貼簿。");
    } catch {
      setStatus("複製失敗，請手動複製。");
    }
  }

  return (
    <div style={{ 
      minHeight: "100vh",
      backgroundColor: colors.bg,
      color: colors.text,
      fontFamily: "system-ui",
      padding: "24px 12px",
      transition: "background 0.3s, color 0.3s"
    }}>
      <div style={{ maxWidth: 980, margin: "0 auto" }}>
        
        {/* Title & Theme Toggle */}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 20 }}>
          <h2 style={{ margin: 0 }}>NEXUS Chat v1.0</h2>
          <button 
            onClick={toggleTheme}
            style={{
              padding: "8px 12px",
              borderRadius: 20,
              border: `1px solid ${colors.border}`,
              backgroundColor: colors.panelBg,
              color: colors.text,
              cursor: "pointer",
              fontSize: "16px"
            }}
          >
            {theme === "light" ? "🌙 深色模式" : "☀️ 淺色模式"}
          </button>
        </div>

        {/* Connection Status Banner */}
        <div style={{ 
          padding: "8px 16px", 
          marginBottom: 16, 
          borderRadius: 8,
          backgroundColor: isConnected ? "#065f46" : colors.panelBg,
          color: isConnected ? "#ffffff" : colors.text,
          border: `1px solid ${isConnected ? "#065f46" : colors.border}`,
          fontWeight: "bold",
          textAlign: "center"
        }}>
          P2P 連線狀態：{isConnected ? "🟢 已連線 (Connected)" : "⚪ 未連線 (Disconnected)"}
        </div>

        {/* My fingerprint */}
        <div style={{ padding: 12, border: `1px solid ${colors.border}`, borderRadius: 12, backgroundColor: colors.panelBg }}>
          <div>我的指紋（Fingerprint）</div>
          <div style={{ fontFamily: "monospace", marginTop: 8, color: theme === 'dark' ? '#86efac' : '#059669' }}>
            {idFp || "初始化中…"}
          </div>

          <div style={{ marginTop: 12 }}>
            <button
              onClick={() => { setMode("A"); resetSession(true); }}
              style={{ marginRight: 8, padding: "6px 12px", cursor: "pointer" }}
            >
              我是 A（發起）
            </button>
            <button
              onClick={() => { setMode("B"); resetSession(true); }}
              style={{ marginRight: 8, padding: "6px 12px", cursor: "pointer" }}
            >
              我是 B（回覆）
            </button>
            <button
              onClick={() => { resetSession(false); }}
              style={{ padding: "6px 12px", cursor: "pointer" }}
            >
              清空本機釘選（Reset）
            </button>
          </div>

          {pinnedPeerFp && (
            <div style={{ marginTop: 10 }}>
              <div style={{ fontSize: 13, color: theme === 'dark' ? '#9ca3af' : '#6b7280' }}>已釘選指紋（Pinned peer）</div>
              <div style={{ fontFamily: "monospace" }}>{pinnedPeerFp}</div>
              <button onClick={unpin} style={{ marginTop: 8, fontSize: 12, cursor: "pointer" }}>
                解除釘選
              </button>
            </div>
          )}
        </div>

        {status && (
          <div style={{ marginTop: 12, padding: 10, border: `1px solid ${colors.border}`, borderRadius: 10, backgroundColor: colors.panelBg }}>
            {status}
          </div>
        )}

        {/* A mode */}
        {mode === "A" && (
          <div style={{ marginTop: 18, padding: 12, border: `1px solid ${colors.border}`, borderRadius: 12, backgroundColor: colors.panelBg }}>
            <h3>A：產生 Offer</h3>
            <button onClick={createOffer} style={{ padding: "8px 16px", cursor: "pointer" }}>1. 產生 Offer Code</button>

            {offerCode && (
              <>
                <p>Offer Code（複製給 B 或用 QR）</p>
                <textarea 
                  value={offerCode} readOnly rows={4} 
                  style={{ width: "100%", backgroundColor: colors.inputBg, color: colors.inputText, border: `1px solid ${colors.border}` }} 
                />
                <div style={{ marginTop: 8 }}>
                  <button onClick={() => copy(offerCode)}>複製 Offer</button>
                </div>
                {offerQR && <div style={{background: 'white', padding: 10, width: 'fit-content', marginTop: 12}}><img src={offerQR} style={{ width: 220, display: 'block' }} /></div>}
              </>
            )}

            <h3 style={{ marginTop: 16 }}>A：輸入 Answer</h3>
            <textarea
              value={inputAnswerCode}
              onChange={(e) => setInputAnswerCode(e.target.value)}
              rows={4}
              style={{ width: "100%", backgroundColor: colors.inputBg, color: colors.inputText, border: `1px solid ${colors.border}` }}
              placeholder="3. 貼上 B 給你的 Answer Code"
            />
            <button onClick={importAnswerAndComputeSAS} style={{ marginTop: 8, padding: "8px 16px", cursor: "pointer" }}>
              4. 完成連線並計算 SAS
            </button>
            {sas && <SasDisplay sas={sas} peerFp={peerFp} keyChanged={keyChanged} verified={verified} confirmVerified={confirmVerified} colors={colors} />}
          </div>
        )}

        {/* B mode */}
        {mode === "B" && (
          <div style={{ marginTop: 18, padding: 12, border: `1px solid ${colors.border}`, borderRadius: 12, backgroundColor: colors.panelBg }}>
            <h3>B：輸入 Offer</h3>
            <textarea
              value={inputOfferCode}
              onChange={(e) => setInputOfferCode(e.target.value)}
              rows={4}
              style={{ width: "100%", backgroundColor: colors.inputBg, color: colors.inputText, border: `1px solid ${colors.border}` }}
              placeholder="2. 貼上 A 給你的 Offer Code"
            />
            <button onClick={importOfferAndCreateAnswer} style={{ marginTop: 8, padding: "8px 16px", cursor: "pointer" }}>
              產生 Answer + 連線 + 計算 SAS
            </button>

            {answerCode && (
              <>
                <p>Answer Code（回傳給 A 或用 QR）</p>
                <textarea 
                  value={answerCode} readOnly rows={4} 
                  style={{ width: "100%", backgroundColor: colors.inputBg, color: colors.inputText, border: `1px solid ${colors.border}` }} 
                />
                <div style={{ marginTop: 8 }}>
                  <button onClick={() => copy(answerCode)}>複製 Answer</button>
                </div>
                {answerQR && <div style={{background: 'white', padding: 10, width: 'fit-content', marginTop: 12}}><img src={answerQR} style={{ width: 220, display: 'block' }} /></div>}
              </>
            )}
            {sas && <SasDisplay sas={sas} peerFp={peerFp} keyChanged={keyChanged} verified={verified} confirmVerified={confirmVerified} colors={colors} />}
          </div>
        )}

        {/* Chat Area */}
        {isConnected && (
          <div style={{ 
            marginTop: 24, 
            border: `1px solid ${colors.border}`, 
            borderRadius: 12, 
            overflow: "hidden",
            backgroundColor: colors.panelBg,
            boxShadow: "0 4px 6px -1px rgba(0, 0, 0, 0.1)"
          }}>
            <div style={{ 
              padding: "12px 16px", 
              backgroundColor: "#065f46", 
              color: "white", 
              fontWeight: "bold",
              display: "flex", justifyContent: "space-between", alignItems: "center"
            }}>
              <span>加密聊天室 ({verified ? "Verified 🔒" : "Unverified ⚠️"})</span>
              {sharedKey && (
                <span style={{ fontSize: 12, opacity: 0.8, cursor: "help" }} title="此為端對端加密 (E2EE) 狀態">
                   🔒 E2EE On
                </span>
              )}
            </div>

            <div style={{ 
              height: 350, 
              overflowY: "auto", 
              padding: "16px", 
              backgroundColor: colors.chatBg,
              display: "flex", flexDirection: "column", gap: 12
            }}>
              {chatLog.length === 0 && (
                <div style={{color: colors.text, opacity: 0.5, textAlign: "center", marginTop: 20, fontSize: 14}}>
                  🔒 通道已建立，傳送第一則訊息吧！<br/>(所有訊息皆已端對端加密)
                </div>
              )}
              
              {chatLog.map((msg, idx) => {
                const isMe = msg.startsWith("我:");
                const content = msg.substring(msg.indexOf(":") + 1).trim();
                return (
                  <div key={idx} style={{ 
                    padding: "10px 14px", 
                    borderRadius: 18, 
                    maxWidth: "75%",
                    wordBreak: "break-word",
                    lineHeight: "1.5",
                    fontSize: "15px",
                    alignSelf: isMe ? "flex-end" : "flex-start",
                    backgroundColor: isMe ? colors.myBubble : colors.peerBubble, 
                    color: isMe ? colors.myText : colors.peerText,          
                    border: isMe ? "none" : `1px solid ${colors.border}`,
                    borderBottomRightRadius: isMe ? 4 : 18, 
                    borderBottomLeftRadius: isMe ? 18 : 4
                  }}>
                    {content}
                  </div>
                );
              })}
            </div>

            <div style={{ 
              padding: 12, 
              borderTop: `1px solid ${colors.border}`, 
              backgroundColor: colors.panelBg,
              display: "flex", gap: 10 
            }}>
              <input 
                style={{ 
                  flex: 1, 
                  padding: "10px 14px", 
                  borderRadius: 20, 
                  border: `1px solid ${colors.border}`,
                  outline: "none",
                  backgroundColor: colors.inputBg,
                  color: colors.inputText,
                  fontSize: "15px"
                }}
                value={msgInput}
                onChange={e => setMsgInput(e.target.value)}
                onKeyDown={e => e.key === "Enter" && sendMessage()}
                placeholder="輸入訊息..."
              />
              <button 
                onClick={sendMessage} 
                style={{ 
                  backgroundColor: "#059669", 
                  color: "white", 
                  border: "none", borderRadius: "20px", padding: "0 20px",
                  fontWeight: "bold", cursor: "pointer"
                }}
              >
                發送
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function SasDisplay({ sas, peerFp, keyChanged, verified, confirmVerified, colors }: any) {
  return (
    <div style={{ marginTop: 12 }}>
      <div>SAS（短碼）</div>
      <div style={{ fontSize: 28, fontWeight: 700, letterSpacing: 2 }}>{sas}</div>
      {peerFp && (
        <p style={{ fontFamily: "monospace", marginTop: 8, color: colors.text }}>對方指紋：{peerFp}</p>
      )}
      {keyChanged && (
        <p style={{ color: "#ef4444", fontWeight: 600 }}>
          ⚠️ Key Changed：對方指紋與釘選不一致，請重新驗證！
        </p>
      )}
      {!verified && (
        <button onClick={confirmVerified} style={{ marginTop: 8, padding: "8px 16px", cursor: "pointer" }}>
          我已核對一致 → 標記 Verified
        </button>
      )}
      {verified && !keyChanged && (
        <p style={{ color: "#22c55e", marginTop: 8 }}>✅ Verified（已驗證）</p>
      )}
    </div>
  );
}