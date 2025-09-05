const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const multer = require("multer");
const cors = require("cors");
const Stripe = require("stripe");

const app = express();
const db = new sqlite3.Database("./school.db");
const upload = multer({ dest: "uploads/" });
const stripe = Stripe(process.env.STRIPE_SECRET || "sk_test_dummy");

const JWT_SECRET = process.env.JWT_SECRET || "changeme";

app.use(cors());
app.use(express.json());
app.use("/uploads", express.static("uploads"));

function auth(req, res, next) {
  const header = req.headers["authorization"];
  if (!header) return res.status(401).send("No token");
  try {
    const token = header.split(" ")[1];
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).send("Invalid token");
  }
}

// ---------- AUTH ----------
app.post("/api/login", (req, res) => {
  const { email, password, apiKey } = req.body;
  db.get("SELECT * FROM schools WHERE api_key = ?", [apiKey], (err, school) => {
    if (!school) return res.status(401).send("Invalid school API key");
    db.get("SELECT * FROM users WHERE email = ? AND school_id = ?", [email, school.id], async (err, user) => {
      if (!user) return res.status(401).send("User not found");
      if (user.password !== password) return res.status(401).send("Wrong password");
      if (user.role === "student" && !user.consent_confirmed) return res.status(403).send("Parental consent required");
      const token = jwt.sign({ id: user.id, role: user.role, school_id: user.school_id }, JWT_SECRET);
      res.json({ token, role: user.role });
    });
  });
});

// ---------- POSTS ----------
app.get("/api/posts", auth, (req, res) => {
  db.all("SELECT * FROM posts WHERE school_id = ?", [req.user.school_id], (err, rows) => res.json(rows));
});

app.post("/api/posts", auth, upload.single("attachment"), (req, res) => {
  if (!["teacher", "admin"].includes(req.user.role)) return res.status(403).send("Forbidden");
  const { title, content, paid, price_cents } = req.body;
  db.run(
    "INSERT INTO posts (school_id, user_id, title, content, attachment, paid, price_cents) VALUES (?,?,?,?,?,?,?)",
    [req.user.school_id, req.user.id, title, content, req.file?.path, paid ? 1 : 0, price_cents || 0],
    function () {
      res.json({ id: this.lastID });
    }
  );
});

// ---------- STRIPE PURCHASE ----------
app.post("/api/create-checkout-session", auth, async (req, res) => {
  const { post_id } = req.body;
  db.get("SELECT * FROM posts WHERE id = ? AND school_id = ?", [post_id, req.user.school_id], async (err, post) => {
    if (!post || !post.paid) return res.status(400).send("Not purchasable");
    const session = await stripe.checkout.sessions.create({
      payment_method_types: ["card"],
      line_items: [
        {
          price_data: {
            currency: "usd",
            product_data: { name: post.title },
            unit_amount: post.price_cents,
          },
          quantity: 1,
        },
      ],
      mode: "payment",
      success_url: "http://localhost:5173/?success",
      cancel_url: "http://localhost:5173/?cancel",
    });
    res.json({ url: session.url });
  });
});

app.listen(3000, () => console.log("Backend running on http://localhost:3000"));
