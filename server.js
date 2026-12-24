const express = require("express");
const cors = require("cors");
const net = require("net");
const crypto = require("crypto");
const rateLimit = require("express-rate-limit");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

app.use("/api", rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  message: { error: "Terlalu banyak permintaan. Coba lagi nanti." }
}));

// Daftar port umum yang diperiksa
const COMMON_PORTS = [
  21, 22, 25, 53, 80, 110, 143,
  443, 465, 587, 993, 995,
  3306, 8080, 8443
];

// Target yang diizinkan dari SnapDeploy
const ALLOWED_TARGETS = (
  process.env.ALLOWED_TARGETS || ""
).split(",").map(x => x.trim()).filter(Boolean);

const API_KEY = process.env.API_KEY || "";
const jobs = new Map();

function authorized(req, res, next) {
  if (!API_KEY || req.headers["x-api-key"] !== API_KEY) {
    return res.status(401).json({
      error: "API key tidak valid."
    });
  }
  next();
}

function checkPort(ip, port) {
  return new Promise(resolve => {
    const socket = new net.Socket();
    let finished = false;

    function done(status) {
      if (finished) return;
      finished = true;
      socket.destroy();
      resolve({ port, status });
    }

    socket.setTimeout(1500);

    socket.connect(port, ip, () => done("OPEN"));

    socket.on("timeout", () => done("FILTERED"));

    socket.on("error", err => {
      if (err.code === "ECONNREFUSED") {
        done("CLOSED");
      } else {
        done("FILTERED");
      }
    });
  });
}

async function scanPorts(ip) {
  const results = [];
  let index = 0;

  async function worker() {
    while (index < COMMON_PORTS.length) {
      const port = COMMON_PORTS[index++];
      const result = await checkPort(ip, port);
      results.push(result);
    }
  }

  await Promise.all([
    worker(),
    worker(),
    worker(),
    worker()
  ]);

  return results.sort((a, b) => a.port - b.port);
}

// Pemeriksaan server
app.get("/api/health", (req, res) => {
  res.json({ status: "OK" });
});

// Memulai pemeriksaan port umum
app.post("/api/scan-ports", authorized, async (req, res) => {
  const ip = String(req.body.ip || "").trim();

  if (!net.isIP(ip)) {
    return res.status(400).json({
      error: "Format IP tidak valid."
    });
  }

  if (!ALLOWED_TARGETS.includes(ip)) {
    return res.status(403).json({
      error: "IP belum terdaftar sebagai target yang diizinkan."
    });
  }

  const id = crypto.randomUUID();

  jobs.set(id, {
    status: "RUNNING",
    ip,
    results: []
  });

  res.json({ scanId: id, status: "RUNNING" });

  try {
    const results = await scanPorts(ip);

    jobs.set(id, {
      status: "COMPLETED",
      ip,
      results
    });
  } catch (error) {
    jobs.set(id, {
      status: "ERROR",
      ip,
      results: []
    });
  }
});

// Mengambil hasil pemeriksaan
app.get("/api/scan-status/:id", authorized, (req, res) => {
  const job = jobs.get(req.params.id);

  if (!job) {
    return res.status(404).json({
      error: "Data pemeriksaan tidak ditemukan."
    });
  }

  res.json(job);
});

// Membersihkan hasil lama
setInterval(() => {
  jobs.clear();
}, 30 * 60 * 1000);

app.listen(PORT, "0.0.0.0", () => {
  console.log("JAYY IP DETECTOR PRO aktif di port " + PORT);
});
