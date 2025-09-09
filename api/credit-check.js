// api/credit-check.js
export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.status(405).json({ success: false, message: "Method not allowed" });
    return;
  }

  try {
    const body = req.body || {};
    const { name, mobile, pan, consent } = body;

    // basic server-side validation
    const errors = {};
    if (!name || String(name).trim().length < 2) errors.name = "Name required";
    if (!/^[6-9]\d{9}$/.test(String(mobile)))
      errors.mobile = "Invalid Indian mobile";
    if (!/^[A-Z]{5}[0-9]{4}[A-Z]{1}$/i.test(String(pan)))
      errors.pan = "Invalid PAN";
    if (!consent) errors.consent = "Consent required";
    if (Object.keys(errors).length)
      return res.status(400).json({ success: false, errors });

    const SUREPASS_URL =
      "https://kyc-api.surepass.io/api/v1/credit-report-experian/fetch-report";
    const BEARER = process.env.SUREPASS_BEARER_TOKEN;
    if (!BEARER)
      return res
        .status(500)
        .json({ success: false, message: "Server misconfigured" });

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

    // Use global fetch (Node 18+ on Vercel supports this)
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

    if (!providerResp.ok) {
      return res
        .status(status)
        .json({
          success: false,
          message: json?.message || json?.error?.message || "Provider error",
          provider_status: status,
        });
    }

    const creditData = json && json.data ? json.data : json;
    return res.status(200).json({
      success: true,
      credit_data: {
        credit_score: creditData.credit_score || creditData.score || null,
        risk_level: creditData.risk_level || creditData.risk || null,
        assessment_date: creditData.assessment_date || null,
        deposit_required: creditData.deposit_required || false,
        deposit_amount: creditData.deposit_amount || null,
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
}
