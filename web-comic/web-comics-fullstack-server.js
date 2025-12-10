const express = require("express");
const bcrypt = require("bcrypt");
const sqlite3 = require("sqlite3").verbose();
const bodyParser = require("body-parser");
const cors = require("cors");
const path = require("path");

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use(express.static("public"));

const db = new sqlite3.Database("./data.db");

// CREATE TABLE USERS IF NOT EXISTS
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    balance INTEGER DEFAULT 0,
    role TEXT
  )`);

  // create default admin
  db.get("SELECT * FROM users WHERE username = ?", ["admin"], async (err, row) => {
    if (!row) {
      const defaultUser = "admin";
      const defaultPass = "admin123";
      const hashed = await bcrypt.hash(defaultPass, 10);

      db.run(
        "INSERT INTO users(username, password, balance, role) VALUES(?,?,?,?)",
        [defaultUser, hashed, 0, "admin"]
      );

      console.log(`Default account created: ${defaultUser} / ${defaultPass}`);
    }
  });
});

// LOGIN API
app.post("/api/login", (req, res) => {
  const { username, password } = req.body;

  db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
    if (!user) return res.json({ success: false, message: "User not found" });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.json({ success: false, message: "Wrong password" });

    res.json({ success: true, username: user.username });
  });
});

// homepage
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public/index.html"));
});

// 404 fallback
app.use((req, res) => {
  res.status(404).send("404 Page Not Found");
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running: http://localhost:${PORT}`));
