const express = require("express");
const sqlite3 = require("sqlite3");
const { open } = require("sqlite");
const path = require("path");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

const dbPath = path.join(__dirname, "hrms.db");
let db = null;

// ----------------------- INITIALIZE DB -----------------------
const initializeDBAndServer = async () => {
  try {
    db = await open({ filename: dbPath, driver: sqlite3.Database });

    await db.exec(`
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
      console.log("✔ Server running at http://localhost:3000/")
    );
  } catch (e) {
    console.log(`DB Error: ${e.message}`);
    process.exit(1);
  }
};

initializeDBAndServer();

// ---------------------- AUTH MIDDLEWARE ----------------------
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  let jwtToken;

  if (authHeader !== undefined) jwtToken = authHeader.split(" ")[1];

  if (jwtToken === undefined) {
    res.status(401).send("Invalid JWT Token");
  } else {
    jwt.verify(jwtToken, "HRMS_SECRET_KEY", (error, payload) => {
      if (error) {
        res.status(401).send("Invalid JWT Token");
      } else {
        req.userId = payload.userId;
        next();
      }
    });
  }
};

// ------------------------- REGISTER -------------------------
app.post("/register", async (req, res) => {
  const { name, email, password } = req.body;

  const checkUserQuery = `SELECT * FROM users WHERE email = ?`;
  const existingUser = await db.get(checkUserQuery, [email]);

  if (existingUser) {
    res.status(400).send("User already exists");
  } else if (password.length < 6) {
    res.status(400).send("Password too short");
  } else {
    const hashedPassword = await bcrypt.hash(password, 10);
    await db.run(
      `INSERT INTO users (name, email, password) VALUES (?, ?, ?)`,
      [name, email, hashedPassword]
    );
    res.send("User registered successfully");
  }
});

// ------------------------- LOGIN -------------------------
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const userQuery = `SELECT * FROM users WHERE email = ?`;
  const user = await db.get(userQuery, [email]);

  if (!user) {
    res.status(400).send("Invalid user");
  } else {
    const isPasswordCorrect = await bcrypt.compare(password, user.password);
    if (!isPasswordCorrect) {
      res.status(400).send("Invalid password");
    } else {
      const payload = { userId: user.user_id };
      const token = jwt.sign(payload, "HRMS_SECRET_KEY");
      res.send({ jwtToken: token });
    }
  }
});

// ------------------------ CREATE TEAM ------------------------
app.post("/teams", authenticateToken, async (req, res) => {
  const { teamName } = req.body;

  try {
    await db.run(`INSERT INTO teams (team_name) VALUES (?)`, [teamName]);
    res.send("Team created successfully");
  } catch {
    res.status(400).send("Team already exists");
  }
});

// ------------------------ GET TEAMS ------------------------
app.get("/teams", authenticateToken, async (req, res) => {
  const teams = await db.all(`SELECT * FROM teams`);
  res.send(teams);
});

// ------------------------ GET EMPLOYEES ------------------------
app.get("/employees", authenticateToken, async (req, res) => {
  const users = await db.all(`SELECT user_id, name, email FROM users`);
  res.send(users);
});

// ------------------------ ASSIGN EMPLOYEE TO TEAM ------------------------
app.post("/assign", authenticateToken, async (req, res) => {
  const { userId, teamId } = req.body;

  await db.run(
    `INSERT INTO employee_team (user_id, team_id) VALUES (?, ?)`,
    [userId, teamId]
  );

  res.send("Employee assigned to team");
});

// ------------------------ GET TEAM MEMBERS ------------------------
app.get("/teams/:teamId/employees", authenticateToken, async (req, res) => {
  const { teamId } = req.params;

  const query = `
    SELECT users.user_id, users.name, users.email
    FROM users
    JOIN employee_team ON users.user_id = employee_team.user_id
    WHERE employee_team.team_id = ?
  `;

  const employees = await db.all(query, [teamId]);
  res.send(employees);
});

module.exports = app;
