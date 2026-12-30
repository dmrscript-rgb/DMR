/**
 * DMR Local Script Transliteration Engine
 * Thai / Pali (UTF-8) -> Lanna Tai Tham Unicode (U+1A20 - U+1AAF)
 * Preserves philology brackets ( ), [ ], { }, < >, ......., superscripts, and line breaks.
 */
(function (global) {
  const SAKOT = "\u1A60"; // ᩠ ตัวเชิง
  const MEDIAL_RA = "\u1A55"; // ᩕ ควบ ร
  const MEDIAL_LA = "\u1A56"; // ᩖ ควบ ล
  const GREAT_SA = "\u1A54"; // ᩔ สฺส

  const V = {
    A: "\u1A61", // ᩡ ะ
    MAI_SAT: "\u1A62", // ᩢ ั
    AA: "\u1A63", // ᩣ า (ปกติ)
    TALL_AA: "\u1A64", // ᩤ า (หางยาว)
    I: "\u1A65", // ᩥ ิ
    II: "\u1A66", // ᩦ ี
    UE: "\u1A67", // ᩧ ึ
    UUE: "\u1A68", // ᩨ ื
    U: "\u1A69", // ᩩ ุ
    UU: "\u1A6A", // ᩪ ู
    O: "\u1A6B", // ᩫ โก่ง / อัว
    OA_BELOW: "\u1A6C", // ᩬ อ ล่าง
    E: "\u1A6E", // ᩮ เ
    AE: "\u1A6F", // ᩯ แ
    OO: "\u1A70", // ᩰ โ
    AI: "\u1A71", // ᩱ ไ
    THAM_AI: "\u1A72", // ᩲ ใ
    MAI_KANG: "\u1A74", // ᩴ นิคหิต / ํ
    TONE1: "\u1A75", // ᩵ ไม้เอก
    TONE2: "\u1A76", // ᩶ ไม้โท
    RA_HAAM: "\u1A7A" // ᩺ การันต์
  };

  // Thai consonant -> Tai Tham consonant
  const CONSONANTS = {
    "ก": "\u1A20", // ᨠ
    "ข": "\u1A21", // ᨡ
    "ฃ": "\u1A22", // ᨢ
    "ค": "\u1A23", // ᨣ
    "ฅ": "\u1A24", // ᨤ
    "ฆ": "\u1A25", // ᨥ
    "ง": "\u1A26", // ᨦ
    "จ": "\u1A27", // ᨧ
    "ฉ": "\u1A28", // ᨨ
    "ช": "\u1A29", // ᨩ
    "ซ": "\u1A2A", // ᨪ
    "ฌ": "\u1A2B", // ᨫ
    "ญ": "\u1A2C", // ᨬ
    "ฎ": "\u1A2F", // ᨯ
    "ฏ": "\u1A2D", // ᨭ
    "ฐ": "\u1A2E", // ᨮ
    "ฑ": "\u1A2F", // ᨯ
    "ฒ": "\u1A30", // ᨰ
    "ณ": "\u1A31", // ᨱ
    "ด": "\u1A2F", // ᨯ
    "ต": "\u1A32", // ᨲ
    "ถ": "\u1A33", // ᨳ
    "ท": "\u1A34", // ᨴ
    "ธ": "\u1A35", // ᨵ
    "น": "\u1A36", // ᨶ
    "บ": "\u1A37", // ᨷ
    "ป": "\u1A38", // ᨸ
    "ผ": "\u1A39", // ᨹ
    "ฝ": "\u1A3A", // ᨺ
    "พ": "\u1A3B", // ᨻ
    "ฟ": "\u1A3C", // ᨼ
    "ภ": "\u1A3D", // ᨽ
    "ม": "\u1A3E", // ᨾ
    "ย": "\u1A3F", // ᨿ
    "ร": "\u1A41", // ᩁ
    "ล": "\u1A43", // ᩃ
    "ว": "\u1A45", // ᩅ
    "ศ": "\u1A46", // ᩆ
    "ษ": "\u1A47", // ᩇ
    "ส": "\u1A48", // ᩈ
    "ห": "\u1A49", // ᩉ
    "ฬ": "\u1A4A", // ᩊ
    "อ": "\u1A4B", // ᩋ
    "ฮ": "\u1A4C" // ᩌ
  };

  // Consonants that traditionally take TALL AA (ᩤ) instead of normal AA (ᩣ)
  const TALL_AA_CONSONANTS = new Set([
    "\u1A23", // ค ᨣ
    "\u1A29", // ช ᨩ
    "\u1A2A", // ซ ᨪ
    "\u1A34", // ท ᨴ
    "\u1A35", // ธ ᨵ
    "\u1A37", // บ ᨷ
    "\u1A3B", // พ ᨻ
    "\u1A3C", // ฟ ᨼ
    "\u1A45" // ว ᩅ
  ]);

  const TONES = {
    "่": V.TONE1,
    "้": V.TONE2,
    "๊": V.TONE2,
    "๋": V.TONE1
  };

  const PUNCT = {
    "ฯ": "\u1AA8", // ᪨
    "๚": "\u1AA9", // ᪩
    "๛": "\u1AAA" // ᪪
  };

  const THAI_DIGITS = {
    "๐": "\u1A90",
    "๑": "\u1A91",
    "๒": "\u1A92",
    "๓": "\u1A93",
    "๔": "\u1A94",
    "๕": "\u1A95",
    "๖": "\u1A96",
    "๗": "\u1A97",
    "๘": "\u1A98",
    "๙": "\u1A99"
  };

  const LEADING_VOWELS = new Set(["เ", "แ", "โ", "ไ", "ใ"]);
  const HO_NAM_TARGETS = new Set(["ง", "ญ", "น", "ม", "ย", "ร", "ล", "ว"]);
  const CLUSTER_FIRST = new Set(["ก", "ข", "ค", "ต", "ป", "ผ", "พ"]);
  const CLUSTER_SECOND = new Set(["ร", "ล", "ว"]);

  function isConsonant(ch) {
    return Boolean(ch && CONSONANTS[ch]);
  }

  function pickAA(lannaBase) {
    return TALL_AA_CONSONANTS.has(lannaBase) ? V.TALL_AA : V.AA;
  }

  function mapTone(ch) {
    return TONES[ch] || "";
  }

  function convertToken(token, mode) {
    if (!token) return "";
    // Auto-detect Pali token if it has Thai Phinthu (ฺ) or Nikhahit (ํ)
    const isPaliToken = mode === "pali" || (mode === "auto" && /[ฺํ]/.test(token));
    const usePaliOO = isPaliToken;

    let out = "";
    let i = 0;
    const len = token.length;

    while (i < len) {
      const ch = token[i];

      // Punctuation & Thai digits
      if (PUNCT[ch]) {
        out += PUNCT[ch];
        i++;
        continue;
      }
      if (THAI_DIGITS[ch]) {
        out += THAI_DIGITS[ch];
        i++;
        continue;
      }

      // Special Thai vocalic ฤ / ฤๅ / ฦ
      if (ch === "ฤ") {
        if (token[i + 1] === "ๅ") {
          out += "\u1A42"; // ᩂ RUE
          i += 2;
        } else {
          out += "\u1A42"; // ᩂ RUE
          i++;
        }
        continue;
      }
      if (ch === "ฦ") {
        out += "\u1A44"; // ᩄ LUE
        i += token[i + 1] === "ๅ" ? 2 : 1;
        continue;
      }

      // Leading Thai vowels (เ แ โ ไ ใ) -> reorder AFTER consonant cluster in Tai Tham
      if (LEADING_VOWELS.has(ch) && isConsonant(token[i + 1])) {
        const lv = ch;
        i++; // move to first consonant

        // Read onset consonant (including ห นำ / อย / consonant clusters)
        let onset = "";
        let lastBase = "";
        const c1 = token[i];
        const c2 = token[i + 1];

        if (!isPaliToken && c1 === "อ" && c2 === "ย" && isConsonant(c2)) {
          onset = "\u1A40"; // ᩀ HIGH YA (อย)
          lastBase = onset;
          i += 2;
        } else if (!isPaliToken && c1 === "ห" && HO_NAM_TARGETS.has(c2)) {
          onset = CONSONANTS["ห"] + SAKOT + CONSONANTS[c2];
          lastBase = CONSONANTS[c2];
          i += 2;
        } else if (!isPaliToken && CLUSTER_FIRST.has(c1) && CLUSTER_SECOND.has(c2) && (token[i + 2] && /[่้๊๋ัาิีึืุูะอวย]/.test(token[i + 2]))) {
          lastBase = CONSONANTS[c1];
          const med = c2 === "ร" ? MEDIAL_RA : c2 === "ล" ? MEDIAL_LA : SAKOT + CONSONANTS["ว"];
          onset = lastBase + med;
          i += 2;
        } else {
          lastBase = CONSONANTS[c1];
          onset = lastBase;
          i++;
        }

        // Read optional tone mark right after onset
        let tone = "";
        const readTone = () => {
          if (TONES[token[i]]) {
            tone = mapTone(token[i]);
            i++;
          }
        };
        readTone();

        // Match compound vowels starting with เ
        if (lv === "เ") {
          // เ-ียะ / เ-ีย (handles tone after ี e.g. เปลี่ยน / เตี้ย)
          if (token[i] === "ี") {
            let look = i + 1;
            let midTone = "";
            if (TONES[token[look]]) {
              midTone = mapTone(token[look]);
              look++;
            }
            if (token[look] === "ย") {
              if (midTone) tone = midTone;
              i = look + 1;
              if (token[i] === "ะ") {
                out += onset + SAKOT + CONSONANTS["ย"] + tone + V.A;
                i++;
              } else {
                out += onset + V.E + SAKOT + CONSONANTS["ย"] + tone;
              }
              continue;
            }
          }
          // เ-ือะ / เ-ือ (handles tone after ื e.g. เมื่อ / เรื่อง)
          if (token[i] === "ื") {
            let look = i + 1;
            let midTone = "";
            if (TONES[token[look]]) {
              midTone = mapTone(token[look]);
              look++;
            }
            if (token[look] === "อ") {
              if (midTone) tone = midTone;
              i = look + 1;
              if (token[i] === "ะ") {
                out += onset + V.E + V.UUE + V.OA_BELOW + tone + V.A;
                i++;
              } else {
                out += onset + V.E + V.UUE + V.OA_BELOW + tone;
              }
              continue;
            }
          }
          // เ-ิ (เ-อ with final consonant, handles tone after ิ e.g. เพิ่ม / เกิด)
          if (token[i] === "ิ") {
            i++;
            readTone();
            out += onset + V.E + V.I + tone;
            continue;
          }
          // เ-าะ / เ-า (handles tone before/after า)
          if (token[i] === "า") {
            i++;
            readTone();
            if (token[i] === "ะ") {
              out += onset + V.E + pickAA(lastBase) + tone + V.A;
              i++;
            } else {
              out += onset + V.E + V.MAI_SAT + pickAA(lastBase) + tone;
            }
            continue;
          }
          // เ-อะ / เ-อ (when อ is followed by end or punctuation or space or ะ)
          if (token[i] === "อ" && (!token[i + 1] || token[i + 1] === "ะ" || !isConsonant(token[i + 1]))) {
            i++;
            if (token[i] === "ะ") {
              out += onset + V.E + V.OA_BELOW + tone + V.A;
              i++;
            } else {
              out += onset + V.E + V.OA_BELOW + tone;
            }
            continue;
          }
          // เ-ะ
          if (token[i] === "ะ") {
            i++;
            out += onset + V.E + tone + V.A;
            continue;
          }
          // เ-็ (short e with final)
          if (token[i] === "็") {
            i++;
            readTone();
            out += onset + V.E + V.MAI_SAT + tone;
            continue;
          }
          // Plain เ-
          out += onset + V.E + tone;
          continue;
        }

        if (lv === "แ") {
          if (token[i] === "ะ") {
            i++;
            out += onset + V.AE + tone + V.A;
          } else if (token[i] === "็") {
            i++;
            out += onset + V.AE + V.MAI_SAT + tone;
          } else {
            out += onset + V.AE + tone;
          }
          continue;
        }

        if (lv === "โ") {
          if (token[i] === "ะ") {
            i++;
            out += onset + V.OO + tone + V.A;
          } else if (usePaliOO) {
            // Traditional Lanna Pali O = ᩮᩣ / ᩮᩤ
            out += onset + V.E + pickAA(lastBase) + tone;
          } else {
            out += onset + V.OO + tone;
          }
          continue;
        }

        if (lv === "ไ") {
          out += onset + V.AI + tone;
          continue;
        }

        if (lv === "ใ") {
          out += onset + V.THAM_AI + tone;
          continue;
        }
      }

      // Pali สฺส -> ᩔ (GREAT SA ligature)
      if (ch === "ส" && token[i + 1] === "ฺ" && token[i + 2] === "ส") {
        out += GREAT_SA;
        i += 3;
        continue;
      }

      // Regular consonant
      if (isConsonant(ch)) {
        let onset = "";
        let lastBase = CONSONANTS[ch];

        // ห นำ / อย (non-Pali)
        if (!isPaliToken && ch === "อ" && token[i + 1] === "ย" && token[i + 2] && /[่้๊๋ัาิีึืุูะำ]/.test(token[i + 2])) {
          onset = "\u1A40"; // ᩀ
          lastBase = onset;
          i += 2;
        } else if (!isPaliToken && ch === "ห" && HO_NAM_TARGETS.has(token[i + 1]) && token[i + 2] && /[่้๊๋ัาิีึืุูะำ]/.test(token[i + 2])) {
          onset = CONSONANTS["ห"] + SAKOT + CONSONANTS[token[i + 1]];
          lastBase = CONSONANTS[token[i + 1]];
          i += 2;
        } else if (!isPaliToken && CLUSTER_FIRST.has(ch) && CLUSTER_SECOND.has(token[i + 1]) && token[i + 2] && /[่้๊๋ัาิีึืุูะำ]/.test(token[i + 2])) {
          const med = token[i + 1] === "ร" ? MEDIAL_RA : token[i + 1] === "ล" ? MEDIAL_LA : SAKOT + CONSONANTS["ว"];
          onset = lastBase + med;
          i += 2;
        } else {
          onset = lastBase;
          i++;
        }

        // Thai Phinthu (ฺ) -> Sakot (᩠) stacking the next consonant
        if (token[i] === "ฺ") {
          out += onset + SAKOT;
          i++;
          continue;
        }

        // Check Thai -ัวะ / -ัว (ั + optional tone + ว)
        if (token[i] === "ั") {
          let t = "";
          let look = i + 1;
          if (TONES[token[look]]) {
            t = mapTone(token[look]);
            look++;
          }
          if (token[look] === "ว") {
            i = look + 1;
            if (token[i] === "ะ") {
              out += onset + V.O + SAKOT + CONSONANTS["ว"] + t + V.A;
              i++;
            } else {
              out += onset + V.O + SAKOT + CONSONANTS["ว"] + t;
            }
            continue;
          }
        }

        // Following vowel/tone/mark attached to this consonant
        let tail = "";
        while (i < len) {
          const nc = token[i];
          if (nc === "ะ") { tail += V.A; i++; }
          else if (nc === "ั") { tail += V.MAI_SAT; i++; }
          else if (nc === "า") { tail += pickAA(lastBase); i++; }
          else if (nc === "ำ") { tail += pickAA(lastBase) + V.MAI_KANG; i++; }
          else if (nc === "ิ") { tail += V.I; i++; }
          else if (nc === "ี") { tail += V.II; i++; }
          else if (nc === "ึ") { tail += V.UE; i++; }
          else if (nc === "ื") { tail += V.UUE; i++; }
          else if (nc === "ุ") { tail += V.U; i++; }
          else if (nc === "ู") { tail += V.UU; i++; }
          else if (nc === "ํ") { tail += V.MAI_KANG; i++; }
          else if (nc === "็") { tail += V.MAI_SAT; i++; }
          else if (nc === "์") { tail += V.RA_HAAM; i++; }
          else if (TONES[nc]) { tail += mapTone(nc); i++; }
          else if (nc === "ฺ") { tail += SAKOT; i++; break; }
          else break;
        }
        out += onset + tail;
        continue;
      }

      // Standalone diacritics / unknown characters -> pass through safely
      if (ch === "ฺ") out += SAKOT;
      else if (ch === "ํ") out += V.MAI_KANG;
      else if (ch === "์") out += V.RA_HAAM;
      else out += ch;
      i++;
    }

    return out;
  }

  /**
   * Transliterate full multi-line Thai/Pali text to Lanna Tai Tham Unicode.
   * Keeps whitespace, line breaks, philology brackets ( ) [ ] { } < > ......., and footnotes untouched.
   */
  function toLanna(text, options = {}) {
    const mode = options.mode || "auto"; // "auto" | "pali" | "thai"
    const str = String(text ?? "");
    if (!str) return "";
    // Split on Thai script runs vs non-Thai runs so brackets, spaces, newlines, digits, footnotes stay exact
    return str.replace(/[\u0E01-\u0E5B]+/g, (seg) => convertToken(seg, mode));
  }

  const LANNA_PALETTE = [
    { ch: "\u1A60", title: "ตัวเชิง (Sakot — ซ้อนพยัญชนะ)" },
    { ch: "\u1A55", title: "ควบ ร (ระโฮง)" },
    { ch: "\u1A56", title: "ควบ ล (ละโฮง)" },
    { ch: "\u1A54", title: "สฺส (สะสองห้อง)" },
    { ch: "\u1A63", title: "สระอา (ปกติ)" },
    { ch: "\u1A64", title: "สระอาหางยาว (สำหรับ ค ท ธ บ ว)" },
    { ch: "\u1A6E", title: "ไม้เก๋ (เ-)" },
    { ch: "\u1A6F", title: "ไม้แก๋ (แ-)" },
    { ch: "\u1A70", title: "ไม้โก๋ (โ-)" },
    { ch: "\u1A71", title: "ไม้ไก๋ (ไ-)" },
    { ch: "\u1A6B", title: "ไม้ก๋ง (-ัว/โ-)" },
    { ch: "\u1A6C", title: "ตัวออล่าง (-อ)" },
    { ch: "\u1A62", title: "ไม้กั๋น (-ั)" },
    { ch: "\u1A74", title: "ไม้กั๋ง / นิคหิต (-ํ)" },
    { ch: "\u1A75", title: "ไม้เยาะ (่)" },
    { ch: "\u1A76", title: "ไม้ขอจ๊าง (้)" },
    { ch: "\u1A7A", title: "ระห้าม / การันต์ (์)" },
    { ch: "\u1AA8", title: "ก๋าน (ฯ จบตอน)" },
    { ch: "\u1AA9", title: "ก๋านคู่ (๚)" },
    { ch: "\u1A90", title: "เลขธรรม ๐" },
    { ch: "\u1A91", title: "เลขธรรม ๑" },
    { ch: "\u1A92", title: "เลขธรรม ๒" },
    { ch: "\u1A93", title: "เลขธรรม ๓" },
    { ch: "\u1A94", title: "เลขธรรม ๔" },
    { ch: "\u1A95", title: "เลขธรรม ๕" }
  ];

  global.DmrLocalScript = {
    toLanna,
    LANNA_PALETTE
  };
})(window);
