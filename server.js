const express = require("express");
const cors = require("cors");
const net = require("net");
const dns = require("dns").promises;
const rateLimit = require("express-rate-limit");

const app = express();

app.use(cors());
app.use(express.json());

app.use("/api/", rateLimit({
  windowMs: 60 * 1000,
  max: 20
}));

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

// Pemeriksaan satu port TCP
app.post("/api/check-port", async (req, res) => {
  const { ip, port } = req.body;

  if (typeof ip !== "string" ||
      !/^[0-9a-fA-F:.]+$/.test(ip)) {
    return res.status(400).json({
      error: "Format IP tidak valid"
    });
  }

  if (!net.isIP(ip)) {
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

  socket.once("error", (err) => {
    finish(err.code === "ECONNREFUSED"
      ? "CLOSED"
      : "FILTERED_OR_UNREACHABLE");
  });

  socket.connect(port, ip);
});

// Pemeriksaan DNS hostname
app.post("/api/dns", async (req, res) => {
  const { hostname } = req.body;

  if (typeof hostname !== "string" ||
      !/^[a-zA-Z0-9.-]+$/.test(hostname)) {
    return res.status(400).json({
      error: "Hostname tidak valid"
    });
  }

  try {
    const records = await dns.lookup(hostname, {
      all: true
    });

    res.json({ hostname, records });
  } catch {
    res.status(404).json({
      error: "DNS tidak ditemukan"
    });
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log("JAYY IP DETECTOR PRO ONLINE");
});
