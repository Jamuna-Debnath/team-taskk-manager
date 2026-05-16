const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static('public'));

// Connect to MongoDB
mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log("MongoDB Connected"))
    .catch(err => console.log(err));

// --- SCHEMAS & MODELS ---
const UserSchema = new mongoose.Schema({
    name: String,
    email: { type: String, unique: true, required: true },
    password: { type: String, required: true },
    role: { type: String, enum: ['Admin', 'Member'], default: 'Member' }
});

const TaskSchema = new mongoose.Schema({
    title: String,
    description: String,
    assignedTo: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    status: { type: String, enum: ['Todo', 'In Progress', 'Done'], default: 'Todo' }
});

const User = mongoose.model('User', UserSchema);
const Task = mongoose.model('Task', TaskSchema);

// --- AUTH MIDDLEWARE ---
const auth = (req, res, next) => {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    try {
        req.user = jwt.verify(token, process.env.JWT_SECRET);
        next();
    } catch (e) { res.status(401).json({ error: 'Invalid Token' }); }
};

// --- ROUTES ---

// 1. Auth Routes
app.post('/api/auth/signup', async (req, res) => {
    try {
        const { name, email, password, role } = req.body;
        const hashedPassword = await bcrypt.hash(password, 8);
        const user = new User({ name, email, password: hashedPassword, role });
        await user.save();

        const token = jwt.sign({ id: user._id, role: user.role, name: user.name }, process.env.JWT_SECRET);

        // FIX: Return the "user" object so the frontend script doesn't crash
        res.status(201).json({
            token,
            user: { id: user._id, name: user.name, role: user.role }
        });
    } catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = await User.findOne({ email });
        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(400).json({ error: 'Invalid credentials' });
        }
        const token = jwt.sign({ id: user._id, role: user.role, name: user.name }, process.env.JWT_SECRET);

        // FIX: Return the "user" object to match frontend expectations
        res.json({
            token,
            user: { id: user._id, name: user.name, role: user.role }
        });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// 2. Task Routes
app.post('/api/auth/signup', async (req, res) => {
    try {
        const { name, email, password, role } = req.body;

        // 1. Check if user already exists
        const existingUser = await User.findOne({ email });
        if (existingUser) return res.status(400).json({ message: "Email already registered" });

        // 2. Hash and Save
        const hashedPassword = await bcrypt.hash(password, 8);
        const user = new User({ name, email, password: hashedPassword, role: role || 'Member' });
        await user.save();

        // 3. Generate token so they login immediately
        const token = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET);

        res.status(201).json({
            token,
            user: { name: user.name, role: user.role }
        });
    } catch (e) {
        console.log("Signup Error:", e.message);
        res.status(400).json({ message: e.message });
    }
});
app.get('/api/tasks', auth, async (req, res) => {
    try {
        const query = req.user.role === 'Admin' ? {} : { assignedTo: req.user.id };
        const tasks = await Task.find(query).populate('assignedTo', 'name');
        res.json(tasks);
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.patch('/api/tasks/:id', auth, async (req, res) => {
    try {
        const task = await Task.findByIdAndUpdate(req.params.id, { status: req.body.status }, { new: true });
        res.json(task);
    } catch (e) { res.status(400).json({ error: e.message }); }
});

app.get('/api/users', auth, async (req, res) => {
    const users = await User.find({}, 'name email role');
    res.json(users);
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));