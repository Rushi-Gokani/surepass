// server.js
import express from "express";
import fetch from "node-fetch";
import crypto from "crypto";
import dotenv from "dotenv";
dotenv.config();

const app = express();

// Use raw body for the proxy route so HMAC is computed on exact bytes
app.use("/shopify/proxy/credit-check", express.raw({ type: "*/*" }));
// You may use express.json() for non-proxy routes if needed
app.use(express.json());

// HMAC verification helper
function verifyShopifyProxyHmac(
  rawBodyBuffer,
  hmacHeader,
  shopifySharedSecret
) {
  if (!hmacHeader || !shopifySharedSecret) return false;
  const digest = crypto
    .createHmac("sha256", shopifySharedSecret)
    .update(rawBodyBuffer)
    .digest("base64");
  try {
    return crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(hmacHeader));
  } catch (e) {
    return false;
  }
}

// Redact helper for safe logs
function redact(data) {
  if (!data || typeof data !== "object") return data;
  const out = {};
  if (data.client_id) out.client_id = data.client_id;
  if (data.credit_score) out.credit_score = data.credit_score;
  if (data.risk_level) out.risk_level = data.risk_level;
  if (data.assessment_date) out.assessment_date = data.assessment_date;
  if (data.deposit_required !== undefined)
    out.deposit_required = data.deposit_required;
  if (data.deposit_amount) out.deposit_amount = data.deposit_amount;
  if (data.ReportNumber) out.ReportNumber = data.ReportNumber;
  return out;
}

app.post("/shopify/proxy/credit-check", async (req, res) => {
  try {
    const raw = req.body; // Buffer from express.raw
    const hmac = req.get("x-shopify-hmac-sha256");
    const shop = req.get("x-shopify-shop-domain") || "unknown-shop";
    const SHOPIFY_SHARED_SECRET = process.env.SHOPIFY_SHARED_SECRET;
    if (!SHOPIFY_SHARED_SECRET) {
      console.error("Missing SHOPIFY_SHARED_SECRET env var");
      return res
        .status(500)
        .json({ success: false, message: "Server misconfigured" });
    }

    if (!verifyShopifyProxyHmac(raw, hmac, SHOPIFY_SHARED_SECRET)) {
      console.warn("Invalid App Proxy HMAC", { shop });
      return res
        .status(401)
        .json({ success: false, message: "Invalid proxy signature" });
    }

    // parse JSON
    let payload;
    try {
      payload = JSON.parse(raw.toString("utf8"));
    } catch (e) {
      return res
        .status(400)
        .json({ success: false, message: "Invalid JSON payload" });
    }

    // Basic validation
    const { name, mobile, pan, consent } = payload || {};
    const errors = {};
    if (!name || String(name).trim().length < 2) errors.name = "Name required";
    if (!/^[6-9]\d{9}$/.test(String(mobile)))
      errors.mobile = "Invalid Indian mobile";
    if (!/^[A-Z]{5}[0-9]{4}[A-Z]{1}$/i.test(String(pan)))
      errors.pan = "Invalid PAN";
    if (!consent) errors.consent = "Consent required";
    if (Object.keys(errors).length)
      return res.status(400).json({ success: false, errors });

    // Support mock for UI testing: /shopify/proxy/credit-check?mock=1
    const urlObj = new URL(req.originalUrl, `https://${req.headers.host}`);
    if (urlObj.searchParams.get("mock") === "1") {
      const sample = {
        success: true,
        credit_data: {
          credit_score: "792",
          risk_level: "low",
          assessment_date: "2024-07-05T17:23:47Z",
          deposit_required: false,
          deposit_amount: null,
          client_id: "credit_report_experian_SivVmssPcdDwdnhnqghz",
          raw: {
            client_id: "credit_report_experian_SivVmssPcdDwdnhnqghz",
            name: String(name),
            mobile: String(mobile),
            pan: String(pan).toUpperCase(),
            credit_score: "792",
            credit_report: {
              CreditProfileHeader: {
                ReportDate: 20240705,
                ReportTime: 172347,
                Version: "V2.4",
                ReportNumber: 1720180426926,
              },
            },
          },
        },
        message: "Static mock response",
      };
      return res.status(200).json(sample);
    }

    // Call Surepass (production base URL)
    const SUREPASS_URL =
      "https://kyc-api.surepass.app/api/v1/credit-report-experian/fetch-report";
    const BEARER = process.env.SUREPASS_BEARER_TOKEN;
    if (!BEARER) {
      console.error("Missing SUREPASS_BEARER_TOKEN env var");
      return res
        .status(500)
        .json({ success: false, message: "Server misconfigured" });
    }

    const providerBody = {
      name: String(name),
      consent:
        String(consent) === "Y" ||
        consent === true ||
        String(consent).toLowerCase() === "y"
          ? "Y"
          : "N",
      mobile: String(mobile),
      pan: String(pan).toUpperCase(),
    };

    const providerResp = await fetch(SUREPASS_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${BEARER}`,
      },
      body: JSON.stringify(providerBody),
    });

    const status = providerResp.status;
    const json = await providerResp.json().catch(() => null);

    console.info("Surepass response", {
      shop,
      status,
      redacted: redact(json?.data || json),
    });

    if (!providerResp.ok) {
      if (
        status === 422 &&
        json &&
        /consumer not found/i.test(String(json.message || ""))
      ) {
        return res.status(422).json({
          success: false,
          code: "CONSUMER_NOT_FOUND",
          message: "Consumer not found in bureau",
          provider_message: json.message || null,
          provider_data: redact(json.data || json),
        });
      }
      return res
        .status(status)
        .json({
          success: false,
          message: json?.message || "Provider error",
          provider_data: redact(json?.data || json),
        });
    }

    // Normalize and return
    const creditData = json && json.data ? json.data : json;
    return res.status(200).json({
      success: true,
      credit_data: {
        credit_score: creditData.credit_score || creditData.score || null,
        risk_level: creditData.risk_level || creditData.risk || null,
        assessment_date: creditData.assessment_date || null,
        deposit_required: creditData.deposit_required || false,
        deposit_amount: creditData.deposit_amount || null,
        client_id: creditData.client_id || null,
        raw: creditData,
      },
      message: json?.message || "Credit assessment completed",
    });
  } catch (err) {
    console.error("Proxy error", err);
    return res
      .status(500)
      .json({ success: false, message: "Internal server error" });
  }
});

// Optional health check (do not expose secrets)
app.get("/health", (req, res) => res.json({ ok: true }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server listening on ${PORT}`));
