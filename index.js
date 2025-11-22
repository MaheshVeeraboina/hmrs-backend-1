const express = require("express");
const Database = require("better-sqlite3");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const path = require("path");

const app = express();
app.use(express.json());

// ---------------------- Database Setup -----------------------
const dbPath = path.join(__dirname, "hrms.db");
const db = new Database(dbPath);

// Create tables if not exists
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  user_id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT,
  email TEXT UNIQUE,
  password TEXT
);

CREATE TABLE IF NOT EXISTS teams (
  team_id INTEGER PRIMARY KEY AUTOINCREMENT,
  team_name TEXT UNIQUE
);

CREATE TABLE IF NOT EXISTS employee_team (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  team_id INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(user_id),
  FOREIGN KEY (team_id) REFERENCES teams(team_id)
);
`);

app.listen(3000, () =>
  console.log("🚀 Server running at http://localhost:3000")
);

// ---------------------- Middleware ----------------------------
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  let token = authHeader?.split(" ")[1];

  if (!token) return res.status(401).send("Invalid JWT Token");

  jwt.verify(token, "HRMS_SECRET_KEY", (error, payload) => {
    if (error) return res.status(401).send("Invalid JWT Token");
    req.userId = payload.userId;
    next();
  });
};

// ---------------------- Register ------------------------------
app.post("/register", async (req, res) => {
  const { name, email, password } = req.body;

  const existingUser = db
    .prepare(`SELECT * FROM users WHERE email = ?`)
    .get(email);

  if (existingUser) return res.status(400).send("User already exists");
  if (password.length < 6) return res.status(400).send("Password too short");

  const hashedPassword = await bcrypt.hash(password, 10);

  db.prepare(
    `INSERT INTO users (name, email, password) VALUES (?, ?, ?)`
  ).run(name, email, hashedPassword);

  res.send("User registered successfully");
});

// ---------------------- Login ------------------------------
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const user = db.prepare(`SELECT * FROM users WHERE email = ?`).get(email);

  if (!user) return res.status(400).send("Invalid user");

  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) return res.status(400).send("Invalid password");

  const token = jwt.sign({ userId: user.user_id }, "HRMS_SECRET_KEY");
  res.send({ jwtToken: token });
});

// ---------------------- Create Team ------------------------
app.post("/teams", authenticateToken, (req, res) => {
  const { teamName } = req.body;

  try {
    db.prepare(`INSERT INTO teams (team_name) VALUES (?)`).run(teamName);
    res.send("Team created successfully");
  } catch {
    res.status(400).send("Team already exists");
  }
});

// ---------------------- Get Teams --------------------------
app.get("/teams", authenticateToken, (req, res) => {
  const teams = db.prepare(`SELECT * FROM teams`).all();
  res.send(teams);
});

// ---------------------- Get Employees ----------------------
app.get("/employees", authenticateToken, (req, res) => {
  const employees = db
    .prepare(`SELECT user_id, name, email FROM users`)
    .all();
  res.send(employees);
});

// ---------------------- Assign Employee --------------------
app.post("/assign", authenticateToken, (req, res) => {
  const { userId, teamId } = req.body;

  db.prepare(
    `INSERT INTO employee_team (user_id, team_id) VALUES (?, ?)`
  ).run(userId, teamId);

  res.send("Employee assigned to team");
});

// ---------------------- Get Team Employees -----------------
app.get("/teams/:teamId/employees", authenticateToken, (req, res) => {
  const { teamId } = req.params;

  const employees = db
    .prepare(
      `
    SELECT users.user_id, users.name, users.email
    FROM users
    JOIN employee_team ON users.user_id = employee_team.user_id
    WHERE employee_team.team_id = ?
  `
    )
    .all(teamId);

  res.send(employees);
});

module.exports = app;
