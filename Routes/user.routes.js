import express from "express";
import db from "../DB/index.js";
import { userSession, usersTable } from "../DB/schema.js";
import { createHmac, randomBytes } from "crypto";
import { eq } from "drizzle-orm";
import jwt from "jsonwebtoken";

const router = express.Router();

router.get("/", async (req, res) => {
  const loggedInUser = req.user;
  if (!loggedInUser) {
    return res.status(401).json({ error: "User not logged In" });
  }
  return res.status(200).json({ success: "You are logged In" });
}); //Current USER

//USER SIGNUP

router.post("/signup", async (req, res) => {
  const { name, email, password } = req.body;
  const existingUser = await db
    .select({
      email: usersTable.email,
    })
    .from(usersTable)
    .where(eq(usersTable.email, email));

  if (existingUser.length > 0) {
    return res.status(400).json({
      error: `User with email:${email} already exists`,
    });
  }

  const salt = randomBytes(256).toString("hex");
  const hashedPassword = createHmac("sha256", salt)
    .update(password)
    .digest("hex");

  const [user] = await db
    .insert(usersTable)
    .values({
      name,
      email,
      password: hashedPassword,
      salt,
    })
    .returning({ id: usersTable.id });
  return res.status(201).json({ status: "success", data: { user: user.id } });
});

//USER LOGIN
router.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const [existingUser] = await db
    .select({
      id: usersTable.id,
      email: usersTable.email,
      salt: usersTable.salt,
      hashedPassword: usersTable.password,
      name: usersTable.name,
    })
    .from(usersTable)
    .where(eq(usersTable.email, email));

  if (!existingUser) {
    return res.status(404).json({
      error: `Invalid email `,
    });
  }

  const salt = existingUser.salt;
  const hashedPassword = existingUser.hashedPassword;

  const newPassword = createHmac("sha256", salt).update(password).digest("hex");

  if (newPassword != hashedPassword) {
    return res.status(401).json({
      error: `Invalid email or password`,
    });
  }
  //Generate Session for Current User

  // const [session] = await db
  //   .insert(userSession)
  //   .values({
  //     userId: existingUser.id,
  //   })
  //   .returning({
  //     id: userSession.userId,
  //   });

  const payload = {
    id: existingUser.id,
    name: existingUser.name,
    email: existingUser.email,
  };

  const token = jwt.sign(payload, process.env.JWT_SECRET);
  return res.status(200).json({
    user: existingUser.name,
    token: token,
  });
});

// Update user details
// router.post('/update' , )

export default router;
