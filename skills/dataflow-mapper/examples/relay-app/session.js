// Third sample target: relay console sessions. Deliberately vulnerable. Never run it.
const express = require("express");
const session = require("express-session");
const jwt = require("jsonwebtoken");
const users = require("./users");

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(session({ secret: "keyboard cat", resave: false, saveUninitialized: true }));

app.post("/login", async (req, res) => {
  const user = await users.check(req.body.name, req.body.password);
  if (!user) return res.status(401).send("no");
  req.session.user = user.id;
  res.send("welcome");
});

app.post("/login/safe", async (req, res) => {
  const user = await users.check(req.body.name, req.body.password);
  if (!user) return res.status(401).send("no");
  req.session.regenerate((err) => {
    if (err) return res.status(500).send("error");
    req.session.user = user.id;
    res.send("welcome");
  });
});

app.get("/api/role", (req, res) => {
  const claims = jwt.decode(req.get("Authorization"));
  res.send(claims.role === "admin" ? users.all() : []);
});

app.get("/api/role/safe", (req, res) => {
  const claims = jwt.verify(req.get("Authorization"), process.env.RELAY_JWT_KEY, {
    algorithms: ["HS256"], audience: "relay",
  });
  res.send(claims.role === "admin" ? users.all() : []);
});

app.listen(3000);
