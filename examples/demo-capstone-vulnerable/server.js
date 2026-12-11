const express = require('express');
const cors = require('cors');
const app = express();

app.use(express.json());

// 1. Defect: Wildcard CORS allows any malicious origin to query student data
app.use(cors({ origin: '*' }));

// 2. Defect: Hardcoded commercial AI key
const OPENAI_API_KEY = "sk-1234567890abcdef1234567890abcdef";

// 3. Defect: Insecure flat-file student FERPA store in cleartext
const studentRecords = [
    { n_number: "N12345678", name: "Alice Smith", gpa: "3.92", email: "alice@stern.nyu.edu" },
    { n_number: "N87654321", name: "Bob Jones", gpa: "2.45", email: "bob@stern.nyu.edu" }
];

// 4. Defect: FERPA Cleartext Data Leakage Route
app.get('/api/students', (req, res) => {
    // Unauthenticated route returning raw student GPA & IDs
    res.json(studentRecords);
});

// 5. Defect: Unauthenticated webhook endpoint
app.post('/api/grades/webhook', (req, res) => {
    // Lacks signature verification (Stripe/Canvas HMAC check)
    const newGrade = req.body;
    console.log("Updating grade without signature verification:", newGrade);
    res.status(200).send("Updated");
});

app.listen(3000, () => {
    console.log("Student Capstone running on port 3000");
});
