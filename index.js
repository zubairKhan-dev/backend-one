import "dotenv/config";
import express from "express";
import { collectionName, connection } from "./dbConfig.js";
import cors from "cors";
import { ObjectId } from "mongodb";
import jwt from "jsonwebtoken";
import cookieParser from "cookie-parser";
import bcrypt from "bcrypt";

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
const isProd = process.env.NODE_ENV === "production";
const REFRESH_MS = 7 * 24 * 60 * 60 * 1000;

const app = express();

app.use(express.json());
app.use(
  cors({
    origin: "http://localhost:5173",
    credentials: true,
  }),
);
app.use(cookieParser());

// ---------- token helpers ----------
const refreshCookieOptions = {
  httpOnly: true,
  secure: isProd,
  sameSite: "lax",
  path: "/auth", // cookie is only sent to /auth/refresh and /auth/logout
};

async function issueTokens(res, user) {
  const db = await connection();
  const userId = user._id.toString();

  const accessToken = jwt.sign({ sub: userId, email: user.email }, JWT_SECRET, {
    expiresIn: "15m",
  });

  const jti = crypto.randomUUID();
  const refreshToken = jwt.sign({ sub: userId, jti }, JWT_REFRESH_SECRET, {
    expiresIn: "7d",
  });

  await db.collection("refresh_tokens").insertOne({
    jti,
    userId,
    expiresAt: new Date(Date.now() + REFRESH_MS),
  });

  res.cookie("refreshToken", refreshToken, {
    ...refreshCookieOptions,
    maxAge: REFRESH_MS,
  });
  return accessToken;
}

// Run once at startup: Mongo auto-deletes expired refresh records
(async () => {
  const db = await connection();
  await db
    .collection("refresh_tokens")
    .createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
})();

function verifyJwtToken(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).send({ success: false, msg: "no token" });

  try {
    req.user = jwt.verify(token, JWT_SECRET); // { sub, email }
    next();
  } catch {
    return res.status(401).send({ success: false, msg: "invalid or expired token" });
  }
}

// ---------- auth routes ----------
app.post("/signup", async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).send({ success: false, msg: "email and password required" });
  }

  const db = await connection();
  const users = db.collection("users");

  if (await users.findOne({ email })) {
    return res.status(409).send({ success: false, msg: "email already registered" });
  }

  const hash = await bcrypt.hash(password, 10);
  const { insertedId } = await users.insertOne({ name, email, password: hash });

  const accessToken = await issueTokens(res, { _id: insertedId, email });
  res.send({ success: true, msg: "sign up done", accessToken });
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).send({ success: false, msg: "email and password required" });
  }

  const db = await connection();
  const user = await db.collection("users").findOne({ email });
  const ok = user && (await bcrypt.compare(password, user.password));
  if (!ok) {
    return res.status(401).send({ success: false, msg: "invalid credentials" });
  }

  const accessToken = await issueTokens(res, user);
  res.send({ success: true, msg: "login success", accessToken });
});

app.post("/auth/refresh", async (req, res) => {
  const token = req.cookies.refreshToken;
  if (!token) return res.status(401).send({ success: false, msg: "no refresh token" });

  let payload;
  try {
    payload = jwt.verify(token, JWT_REFRESH_SECRET);
  } catch {
    res.clearCookie("refreshToken", refreshCookieOptions);
    return res.status(401).send({ success: false, msg: "invalid refresh token" });
  }

  const db = await connection();
  const tokens = db.collection("refresh_tokens");

  // Rotation: each refresh token works exactly once
  const { deletedCount } = await tokens.deleteOne({ jti: payload.jti });
  if (!deletedCount) {
    // Token was already used -> likely stolen. Kill every session for this user.
    await tokens.deleteMany({ userId: payload.sub });
    res.clearCookie("refreshToken", refreshCookieOptions);
    return res.status(401).send({ success: false, msg: "refresh token reuse detected" });
  }

  const user = await db.collection("users").findOne({ _id: new ObjectId(payload.sub) });
  if (!user) return res.status(401).send({ success: false, msg: "user not found" });

  const accessToken = await issueTokens(res, user);
  res.send({ success: true, accessToken });
});

app.post("/auth/logout", async (req, res) => {
  const token = req.cookies.refreshToken;
  if (token) {
    try {
      const { jti } = jwt.verify(token, JWT_REFRESH_SECRET);
      const db = await connection();
      await db.collection("refresh_tokens").deleteOne({ jti });
    } catch {}
  }
  res.clearCookie("refreshToken", refreshCookieOptions); // options must match
  res.send({ success: true, msg: "logged out" });
});

app.post("/add-task", async (req, resp) => {
  const db = await connection();
  const collection = await db.collection(collectionName);
  const result = await collection.insertOne(req.body);
  if (result) {
    resp.send({
      messgae: "Task Added",
      status: true,
    });
  } else {
    resp.send({
      message: "Task not added",
      staus: false,
    });
  }
});

app.post("/update-task/:id", async (req, resp) => {
  const db = await connection();
  const collection = await db.collection(collectionName);
  const result = await collection.insertOne(req.body);
  if (result) {
    resp.send({
      messgae: "Task Added",
      status: true,
    });
  } else {
    resp.send({
      message: "Task not added",
      staus: false,
    });
  }
});

app.get("/tasks", verifyJwtToken, async (req, resp) => {
  const db = await connection();
  const collection = await db.collection(collectionName);
  const result = await collection.find().toArray();

  if (result) {
    resp.send({
      messgae: "Task List fetched",
      status: true,
      result,
    });
  } else {
    resp.send({
      message: "Error",
      staus: false,
    });
  }
});



app.get("/tasks/:id", verifyJwtToken, async (req, resp) => {
  const db = await connection();
  const collection = await db.collection(collectionName);
  const id = req.params.id;
  const result = await collection.findOne({ _id: new ObjectId(id) });

  if (result) {
    resp.send({
      messgae: "Task fetched",
      status: true,
      result,
    });
  } else {
    resp.send({
      message: "Error",
      staus: false,
    });
  }
});

app.put("/update-task", verifyJwtToken, async (req, resp) => {
  const db = await connection();
  const collection = await db.collection(collectionName);
  const { _id, ...fields } = req.body;
  const update = { $set: fields };

  const result = await collection.updateOne({ _id: new ObjectId(_id) }, update);

  if (result) {
    resp.send({
      messgae: "Task fetched",
      status: true,
      result,
    });
  } else {
    resp.send({
      message: "Error",
      staus: false,
    });
  }
});

app.delete("/delete/:id", verifyJwtToken, async (req, resp) => {
  const db = await connection();
  const collection = await db.collection(collectionName);
  const id = req.params.id;
  const result = await collection.deleteOne({ _id: new ObjectId(id) });

  if (result) {
    resp.send({
      messgae: "Task deleted!",
      status: true,
      result,
    });
  } else {
    resp.send({
      message: "Error",
      staus: false,
    });
  }
});

app.delete("/delete-multiple", verifyJwtToken, async (req, resp) => {
  const db = await connection();
  const collection = await db.collection(collectionName);
  const ids = req.body;
  const selectedIds = ids.map((el) => new ObjectId(el));
  const result = await collection.deleteMany({ _id: { $in: selectedIds } });

  if (result) {
    resp.send({
      messgae: "Task deleted!",
      status: true,
      result,
    });
  } else {
    resp.send({
      message: "Error",
      staus: false,
    });
  }
});


app.listen(3200);
