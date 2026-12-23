const express = require("express");
const cors = require("cors");
const net = require("net");
const rateLimit = require("express-rate-limit");

const app = express();

app.use(cors());
app.use(express.json({ limit: "10kb" }));

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20
});

app.use("/api", limiter);

function authenticate(req, res, next) {
  const key = req.headers["x-api-key"];

  if (!process.env.API_KEY ||
      key !== process.env.API_KEY) {
    return res.status(401).json({
      error: "Unauthorized"
    });
  }

  next();
}

app.get("/", (req, res) => {
  res.json({
    app: "JAYY IP DETECTOR PRO",
    status: "ONLINE",
    version: "1.0.0"
  });
});

app.get("/api/health", (req, res) => {
  res.json({ status: "OK" });
});

app.post("/api/check-port", authenticate, (req, res) => {
  const { ip, port } = req.body;

  if (typeof ip !== "string" || !net.isIP(ip)) {
    return res.status(400).json({
      error: "IPv4 atau IPv6 tidak valid"
    });
  }

  if (!Number.isInteger(port) ||
      port < 1 || port > 65535) {
    return res.status(400).json({
      error: "Port tidak valid"
    });
  }

  const allowed = (process.env.ALLOWED_TARGETS || "")
    .split(",")
    .map(x => x.trim())
    .filter(Boolean);

  if (!allowed.includes(ip)) {
    return res.status(403).json({
      error: "IP belum terdaftar sebagai target yang diizinkan"
    });
  }

  const socket = new net.Socket();
  let finished = false;

  const finish = (status) => {
    if (finished) return;
    finished = true;
    socket.destroy();

    res.json({
      ip,
      version: net.isIP(ip) === 4 ? "IPv4" : "IPv6",
      port,
      status
    });
  };

  socket.setTimeout(5000);

  socket.once("connect", () => finish("OPEN"));

  socket.once("timeout", () =>
    finish("FILTERED_OR_TIMEOUT")
  );

  socket.once("error", err => {
    finish(err.code === "ECONNREFUSED"
      ? "CLOSED"
      : "FILTERED_OR_UNREACHABLE");
  });

  socket.connect(port, ip);
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log("JAYY IP DETECTOR PRO ONLINE");
});
