require("dotenv").config();
const express = require("express");
const crypto = require("crypto");

const app = express();

// Capture raw body FIRST
app.use(express.raw({ type: '*/*' }));

// Parse JSON after raw capture
app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf;
  }
}));

const ZOOM_SECRET = process.env.ZOOM_WEBHOOK_SECRET_TOKEN;
const SFMC_CLIENT_ID = process.env.SFMC_CLIENT_ID;
const SFMC_CLIENT_SECRET = process.env.SFMC_CLIENT_SECRET;

if (!ZOOM_SECRET) {
  console.error("ZOOM_WEBHOOK_SECRET_TOKEN is required!");
  process.exit(1);
}

// Health check + Zoom GET validation
app.get("/", (req, res) => {
  const { token, challenge } = req.query;
  
  // Zoom GET validation
  if (token && challenge && ZOOM_SECRET) {
    const expectedToken = crypto
      .createHmac("sha256", ZOOM_SECRET)
      .update(challenge)
      .digest("hex");
    
    if (token === expectedToken) {
      return res.status(200).json({ encryptedToken: token });
    }
  }
  
  res.json({ 
    message: "Zoom + SFMC Webhook Server",
    status: "healthy",
    timestamp: new Date().toISOString()
  });
});

app.post("/webhook", (req, res) => {
  const rawBody = req.rawBody.toString();
  let body;
  
  try {
    body = JSON.parse(rawBody);
  } catch (err) {
    return res.status(400).json({ error: "Invalid JSON" });
  }

  console.log("Event received:", body.event || body);

  // ZOOM WEBHOOK HANDLING
  if (body.event) {
    return handleZoomEvent(req, res, body);
  }

  // SFMC FUEL SDK HANDLING
  if (body.dataExtensionObject || body.keyData) {
    return handleSFMCEvent(req, res, body);
  }

  res.status(200).json({ message: "Event ignored" });
});

function handleZoomEvent(req, res, body) {
  const event = body.event;

  // Zoom URL validation (POST)
  if (event === "endpoint.url_validation") {
    const plainToken = body.payload.plainToken;
    const encryptedToken = crypto
      .createHmac("sha256", ZOOM_SECRET)
      .update(plainToken)
      .digest("hex");

    return res.status(200).json({ encryptedToken });
  }

  // Zoom signature validation
  const timestamp = req.headers["x-zm-request-timestamp"];
  const signature = req.headers["x-zm-signature"];

  if (!timestamp || !signature) {
    return res.status(401).json({ message: "Missing Zoom headers" });
  }

  const message = `v0:${timestamp}:${req.rawBody}`;
  const hash = crypto.createHmac("sha256", ZOOM_SECRET).update(message).digest("hex");
  const expectedSignature = `v0=${hash}`;

  if (expectedSignature !== signature) {
    console.error("Zoom signature mismatch");
    return res.status(401).json({ message: "Unauthorized" });
  }

  console.log("✅ Zoom event:", event);
  res.status(200).json({ message: "Zoom OK" });
}

function handleSFMCEvent(req, res, body) {
  // SFMC sends these formats:
  // 1. Data Extension Triggered Sends
  // 2. Automation/Activity events
  // 3. Custom Events
  
  console.log("✅ SFMC event:", {
    keyData: body.keyData,
    dataExtensionObject: body.dataExtensionObject?.Name,
    eventType: body.eventType
  });

  // Process SFMC data here
  // Example: Save to database, send notifications, etc.
  
  // SFMC expects 200 OK immediately
  res.status(200).json({ 
    message: "SFMC OK",
    receivedAt: new Date().toISOString()
  });
}

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`🚀 Webhook server running on port ${PORT}`);
  console.log(`📍 Root: https://your-app.onrender.com/`);
  console.log(`📍 Webhook: https://your-app.onrender.com/webhook`);
});
