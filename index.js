import "dotenv/config";
import express from "express";
import { collectionName, connection } from "./dbConfig.js";
import cors from "cors";
import { ObjectId } from "mongodb";
import jwt from "jsonwebtoken";
import cookieParser from "cookie-parser";

const JWT_SECRET = process.env.JWT_SECRET;

const app = express();

app.use(express.json());
app.use(
  cors({
    origin: "http://localhost:5173",
    credentials: true,
  }),
);
app.use(cookieParser());

app.post("/signup", async (req, res) => {
  const userData = req.body;
  console.log(userData);

  if ((userData?.email || userData?.name) && userData.password) {
    const db = await connection();
    const collection = await db.collection("users");
    const result = await collection.insertOne(userData);
    if (result) {
      jwt.sign(userData, JWT_SECRET, { expiresIn: "5d" }, (error, token) => {
        res.send({
          success: true,
          msg: "sign up done",
          token,
        });
      });
    } else {
      res.send({
        success: false,
        msg: "signup failed",
      });
    }
  } else {
    res.send({
      success: false,
      msg: "signup failed",
    });
  }
});

app.post("/login", async (req, res) => {
  const userData = req.body;
  console.log(userData);

  if ((userData?.email || userData?.name) && userData.password) {
    const db = await connection();
    const collection = await db.collection("users");
    const result = await collection.findOne({
      email: userData.email,
      password: userData.password,
    });
    if (result) {
      jwt.sign(userData, JWT_SECRET, { expiresIn: "5d" }, (error, token) => {
        res.send({
          success: true,
          msg: "login success",
          token,
        });
      });
    } else {
      res.send({
        success: false,
        msg: "login failed",
      });
    }
  } else {
    res.send({
      success: false,
      msg: "user not found",
    });
  }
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

function verifyJwtToken(req, resp, next) {
  const token = req.cookies["token"];
  console.log("TOKEN==>", token, req.cookies);

  jwt.verify(token, JWT_SECRET, (error, decoded) => {
    if (error) {
      return resp.send({
        msg: "invalid token",
        success: false,
      });
    }
    console.log(decoded);
    next();
  });
}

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

app.post("/logout", (req, res) => {
  res.clearCookie("token", {
    httpOnly: true,
    sameSite: "lax",
    secure: false, // must match the options used in res.cookie
  });
  res.send({ success: true, msg: "logged out" });
});

app.listen(3200);
