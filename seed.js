require("dotenv").config();

const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");

const userSchema = new mongoose.Schema({
  username: {
    type: String,
    unique: true,
  },

  password: String,

  name: String,

  role: String,
});

const User = mongoose.model(
  "User",
  userSchema
);

async function seed() {
  try {
    await mongoose.connect(
      process.env.MONGO_URI
    );

    console.log(
      "MongoDB Connected Successfully"
    );

    /*
      تنظيف الحسابات القديمة
    */

    await User.deleteMany({});

    const accounts = [
      {
        username: "admin",
        password: "admin123",
        name: "مدير SchoolMate",
        role: "admin",
      },

      {
        username: "teacher",
        password: "teacher123",
        name: "أستاذ SchoolMate",
        role: "teacher",
      },

      {
        username: "student1",
        password: "student123",
        name: "أحمد محمد",
        role: "student",
      },

      {
        username: "student2",
        password: "student123",
        name: "عمر علي",
        role: "student",
      },

      {
        username: "student3",
        password: "student123",
        name: "محمد خالد",
        role: "student",
      },

      {
        username: "student4",
        password: "student123",
        name: "يوسف أحمد",
        role: "student",
      },

      {
        username: "student5",
        password: "student123",
        name: "عبدالرحمن محمود",
        role: "student",
      },
    ];

    for (const account of accounts) {
      const hashedPassword =
        await bcrypt.hash(
          account.password,
          10
        );

      await User.create({
        username:
          account.username,

        password:
          hashedPassword,

        name:
          account.name,

        role:
          account.role,
      });
    }

    console.log("");
    console.log(
      "================================"
    );
    console.log(
      "SchoolMate Demo Accounts"
    );
    console.log(
      "================================"
    );

    console.log(
      "ADMIN   : admin / admin123"
    );

    console.log(
      "TEACHER : teacher / teacher123"
    );

    console.log(
      "STUDENT1: student1 / student123"
    );

    console.log(
      "STUDENT2: student2 / student123"
    );

    console.log(
      "STUDENT3: student3 / student123"
    );

    console.log(
      "STUDENT4: student4 / student123"
    );

    console.log(
      "STUDENT5: student5 / student123"
    );

    console.log(
      "================================"
    );

    await mongoose.disconnect();

    console.log(
      "Database seed completed."
    );
  } catch (error) {
    console.error(
      "Seed error:",
      error.message
    );

    process.exit(1);
  }
}

seed();