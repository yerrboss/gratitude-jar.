import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();

const app = express();
app.use(express.json());
app.use(cors());

// Use a variable for the secret to ensure it matches everywhere
const JWT_SECRET = process.env.JWT_SECRET || "SUPER_SECRET_REPLACE_THIS";

// --- MongoDB Connection with Error Logs ---
const mongoURI = process.env.MONGO_URI || 'mongodb://localhost:27017/gratitude_jar';

mongoose.connect(mongoURI)
  .then(() => console.log("✅ Successfully connected to MongoDB"))
  .catch(err => {
    console.error("❌ MongoDB Connection Error:", err.message);
    console.log("Tip: Check your .env file or make sure MongoDB is running.");
  });

// --- User Schema ---
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  notes: { 
    type: [{ text: String, createdAt: { type: Date, default: Date.now } }],
    default: [] // This ensures the array exists immediately
  }
});

const User = mongoose.model("User", userSchema);

// --- Auth Routes ---

app.post("/register", async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).send("Username and password required");
    
    const hashedPassword = await bcrypt.hash(password, 10);
    const user = new User({ username, password: hashedPassword });
    await user.save();
    res.status(201).send("User created");
  } catch (e) { 
    res.status(400).send("Username taken or invalid data"); 
  }
});

app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await User.findOne({ username });
    if (user && await bcrypt.compare(password, user.password)) {
      const token = jwt.sign({ userId: user._id }, JWT_SECRET);
      res.json({ token, username });
    } else {
      res.status(401).send("Invalid credentials");
    }
  } catch (e) {
    res.status(500).send("Server error during login");
  }
});

// --- Notes Routes ---

app.get("/notes", async (req, res) => {
  try {
    const token = req.headers.authorization?.split(" ")[1] || req.headers.authorization;
    if (!token) return res.status(401).send("Access denied: No token provided");
    
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(decoded.userId);
    res.json(user.notes || []);
  } catch (e) {
    res.status(401).send("Invalid session. Please login again.");
  }
});

app.post("/notes", async (req, res) => {
  try {
    const token = req.headers.authorization;
    if (!token) return res.status(401).send("Access denied");
    
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(decoded.userId);
    
    if (!req.body.text) return res.status(400).send("Note text is empty");
    
    user.notes.push({ text: req.body.text });
    await user.save();
    res.json(user.notes);
  } catch (e) {
    res.status(500).send("Error saving note");
  }
});

// Start the server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server is flying at http://localhost:${PORT}`);
});