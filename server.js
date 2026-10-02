require("dotenv").config();

const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();

app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 5000;

// =========================
// MongoDB Schemas
// =========================

const userSchema = new mongoose.Schema(
  {
    username: {
      type: String,
      unique: true,
      required: true,
      trim: true,
    },

    password: {
      type: String,
      required: true,
    },

    name: {
      type: String,
      required: true,
      trim: true,
    },

    role: {
      type: String,
      enum: ["admin", "teacher", "student"],
      required: true,
    },
  },
  { timestamps: true }
);

const taskSchema = new mongoose.Schema(
  {
    title: String,
    subject: String,
    description: String,
    dueDate: String,

    createdBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
    },
  },
  { timestamps: true }
);

const newsSchema = new mongoose.Schema(
  {
    title: String,
    content: String,

    createdBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
    },
  },
  { timestamps: true }
);

const notificationSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
    },

    title: String,

    message: String,

    read: {
      type: Boolean,
      default: false,
    },
  },
  { timestamps: true }
);

const questionSchema = new mongoose.Schema(
  {
    studentId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
    },

    question: String,

    answer: {
      type: String,
      default: "",
    },

    answered: {
      type: Boolean,
      default: false,
    },
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);
const Task = mongoose.model("Task", taskSchema);
const News = mongoose.model("News", newsSchema);
const Notification = mongoose.model(
  "Notification",
  notificationSchema
);
const Question = mongoose.model("Question", questionSchema);

// =========================
// Authentication Middleware
// =========================

function auth(req, res, next) {
  try {
    const header = req.headers.authorization;

    if (!header) {
      return res.status(401).json({
        message: "غير مصرح",
      });
    }

    const parts = header.split(" ");

    if (parts.length !== 2 || parts[0] !== "Bearer") {
      return res.status(401).json({
        message: "صيغة التوكن غير صحيحة",
      });
    }

    const token = parts[1];

    const decoded = jwt.verify(
      token,
      process.env.JWT_SECRET
    );

    req.user = decoded;

    next();
  } catch (error) {
    console.error("Auth error:", error.message);

    return res.status(401).json({
      message: "جلسة الدخول غير صالحة",
    });
  }
}

// =========================
// Health
// =========================

app.get("/api/health", (req, res) => {
  res.json({
    status: "OK",
    message: "Backend يعمل بشكل صحيح",
  });
});

// =========================
// LOGIN
// =========================

app.post("/api/auth/login", async (req, res) => {
  try {
    const username = String(
      req.body.username || ""
    ).trim();

    const password = String(
      req.body.password || ""
    );

    if (!username) {
      return res.status(400).json({
        message: "اكتب اسم المستخدم",
        field: "username",
      });
    }

    if (!password) {
      return res.status(400).json({
        message: "اكتب كلمة المرور",
        field: "password",
      });
    }

    const user = await User.findOne({
      username,
    });

    if (!user) {
      return res.status(401).json({
        message: "اسم المستخدم غير صحيح",
        field: "username",
      });
    }

    const validPassword =
      await bcrypt.compare(
        password,
        user.password
      );

    if (!validPassword) {
      return res.status(401).json({
        message: "كلمة المرور غير صحيحة",
        field: "password",
      });
    }

    const token = jwt.sign(
      {
        id: user._id,
        username: user.username,
        name: user.name,
        role: user.role,
      },
      process.env.JWT_SECRET,
      {
        expiresIn: "7d",
      }
    );

    res.json({
      token,

      user: {
        id: user._id,
        username: user.username,
        name: user.name,
        role: user.role,
      },
    });
  } catch (error) {
    console.error(
      "Login error:",
      error
    );

    res.status(500).json({
      message:
        "حدث خطأ أثناء تسجيل الدخول",
    });
  }
});

// =========================
// CURRENT USER
// =========================

app.get("/api/me", auth, async (req, res) => {
  try {
    const user = await User.findById(
      req.user.id
    ).select("-password");

    if (!user) {
      return res.status(404).json({
        message: "المستخدم غير موجود",
      });
    }

    res.json(user);
  } catch (error) {
    console.error(error);

    res.status(500).json({
      message:
        "تعذر تحميل بيانات المستخدم",
    });
  }
});

// ==================================================
// STUDENT MANAGEMENT
// ==================================================

// GET STUDENTS

app.get(
  "/api/users/students",
  auth,
  async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res.status(403).json({
          message:
            "هذه العملية متاحة للمدير فقط",
        });
      }

      const students =
        await User.find({
          role: "student",
        })
          .select("-password")
          .sort({ createdAt: -1 });

      res.json(students);
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر تحميل الطلاب",
      });
    }
  }
);

// ADD STUDENT

app.post(
  "/api/users/students",
  auth,
  async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res.status(403).json({
          message:
            "إضافة الطلاب متاحة للمدير فقط",
        });
      }

      const name = String(
        req.body.name || ""
      ).trim();

      const username = String(
        req.body.username || ""
      ).trim();

      const password = String(
        req.body.password || ""
      );

      if (
        !name ||
        !username ||
        !password
      ) {
        return res.status(400).json({
          message:
            "اسم الطالب واسم المستخدم وكلمة المرور مطلوبة",
        });
      }

      if (password.length < 6) {
        return res.status(400).json({
          message:
            "كلمة المرور يجب أن تكون 6 أحرف على الأقل",
        });
      }

      const existingUser =
        await User.findOne({
          username,
        });

      if (existingUser) {
        return res.status(400).json({
          message:
            "اسم المستخدم مستخدم بالفعل",
        });
      }

      const hashedPassword =
        await bcrypt.hash(
          password,
          10
        );

      const student =
        await User.create({
          username,
          password: hashedPassword,
          name,
          role: "student",
        });

      res.status(201).json({
        message:
          "تم إنشاء حساب الطالب بنجاح",

        student: {
          id: student._id,
          username: student.username,
          name: student.name,
          role: student.role,
        },
      });
    } catch (error) {
      console.error(
        "Create student error:",
        error
      );

      if (
        error.code === 11000
      ) {
        return res.status(400).json({
          message:
            "اسم المستخدم مستخدم بالفعل",
        });
      }

      res.status(500).json({
        message:
          "تعذر إنشاء حساب الطالب",
      });
    }
  }
);

// UPDATE STUDENT

app.put(
  "/api/users/students/:id",
  auth,
  async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res.status(403).json({
          message:
            "التعديل متاح للمدير فقط",
        });
      }

      const student =
        await User.findOne({
          _id: req.params.id,
          role: "student",
        });

      if (!student) {
        return res.status(404).json({
          message:
            "الطالب غير موجود",
        });
      }

      const name =
        req.body.name !== undefined
          ? String(req.body.name).trim()
          : "";

      const username =
        req.body.username !== undefined
          ? String(
              req.body.username
            ).trim()
          : "";

      const password =
        req.body.password !== undefined
          ? String(
              req.body.password
            )
          : "";

      if (name) {
        student.name = name;
      }

      if (username) {
        const existingUser =
          await User.findOne({
            username,
            _id: {
              $ne: student._id,
            },
          });

        if (existingUser) {
          return res.status(400).json({
            message:
              "اسم المستخدم مستخدم بالفعل",
          });
        }

        student.username =
          username;
      }

      if (password) {
        if (password.length < 6) {
          return res.status(400).json({
            message:
              "كلمة المرور يجب أن تكون 6 أحرف على الأقل",
          });
        }

        student.password =
          await bcrypt.hash(
            password,
            10
          );
      }

      await student.save();

      res.json({
        message:
          "تم تعديل بيانات الطالب بنجاح",
      });
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر تعديل بيانات الطالب",
      });
    }
  }
);

// DELETE STUDENT

app.delete(
  "/api/users/students/:id",
  auth,
  async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res.status(403).json({
          message:
            "حذف الطلاب متاح للمدير فقط",
        });
      }

      const student =
        await User.findOne({
          _id: req.params.id,
          role: "student",
        });

      if (!student) {
        return res.status(404).json({
          message:
            "الطالب غير موجود",
        });
      }

      await User.findByIdAndDelete(
        req.params.id
      );

      await Notification.deleteMany({
        userId: req.params.id,
      });

      await Question.deleteMany({
        studentId: req.params.id,
      });

      res.json({
        message:
          "تم حذف الطالب بنجاح",
      });
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر حذف الطالب",
      });
    }
  }
);

// ==================================================
// TASKS
// ==================================================

// GET TASKS

app.get(
  "/api/tasks",
  auth,
  async (req, res) => {
    try {
      const tasks =
        await Task.find()
          .sort({
            createdAt: -1,
          })
          .populate(
            "createdBy",
            "name"
          );

      res.json(tasks);
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر تحميل الواجبات",
      });
    }
  }
);

// ADD TASK - TEACHER

app.post(
  "/api/tasks",
  auth,
  async (req, res) => {
    try {
      if (
        req.user.role !==
        "teacher"
      ) {
        return res.status(403).json({
          message:
            "إضافة الواجبات متاحة للمدرس فقط",
        });
      }

      const title = String(
        req.body.title || ""
      ).trim();

      const subject = String(
        req.body.subject || ""
      ).trim();

      const description =
        String(
          req.body.description || ""
        ).trim();

      const dueDate = String(
        req.body.dueDate || ""
      ).trim();

      if (!title || !description) {
        return res.status(400).json({
          message:
            "عنوان الواجب والوصف مطلوبان",
        });
      }

      const task =
        await Task.create({
          title,
          subject,
          description,
          dueDate,
          createdBy:
            req.user.id,
        });

      const students =
        await User.find({
          role: "student",
        });

      if (students.length > 0) {
        const notifications =
          students.map(
            (student) => ({
              userId:
                student._id,
              title:
                "واجب جديد",
              message:
                `تم إضافة واجب جديد: ${title}`,
              read: false,
            })
          );

        await Notification.insertMany(
          notifications
        );
      }

      res.status(201).json({
        message:
          "تم إضافة الواجب بنجاح",
        task,
      });
    } catch (error) {
      console.error(
        "Create task error:",
        error
      );

      res.status(500).json({
        message:
          "تعذر إضافة الواجب",
      });
    }
  }
);

// DELETE TASK - TEACHER

app.delete(
  "/api/tasks/:id",
  auth,
  async (req, res) => {
    try {
      if (
        req.user.role !==
        "teacher"
      ) {
        return res.status(403).json({
          message:
            "حذف الواجبات متاح للمدرس فقط",
        });
      }

      const task =
        await Task.findById(
          req.params.id
        );

      if (!task) {
        return res.status(404).json({
          message:
            "الواجب غير موجود",
        });
      }

      await Task.findByIdAndDelete(
        req.params.id
      );

      res.json({
        message:
          "تم حذف الواجب بنجاح",
      });
    } catch (error) {
      console.error(
        "Delete task error:",
        error
      );

      res.status(500).json({
        message:
          "تعذر حذف الواجب",
      });
    }
  }
);

// ==================================================
// NEWS
// ==================================================

// GET NEWS

app.get(
  "/api/news",
  auth,
  async (req, res) => {
    try {
      const news =
        await News.find()
          .sort({
            createdAt: -1,
          })
          .populate(
            "createdBy",
            "name role"
          );

      res.json(news);
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر تحميل الأخبار",
      });
    }
  }
);

// ADD NEWS - ADMIN + TEACHER

app.post(
  "/api/news",
  auth,
  async (req, res) => {
    try {
      if (
        req.user.role !== "admin" &&
        req.user.role !== "teacher"
      ) {
        return res.status(403).json({
          message:
            "إضافة الأخبار متاحة للمدير والمدرس فقط",
        });
      }

      const title = String(
        req.body.title || ""
      ).trim();

      const content = String(
        req.body.content || ""
      ).trim();

      if (!title || !content) {
        return res.status(400).json({
          message:
            "عنوان الخبر والمحتوى مطلوبان",
        });
      }

      const news =
        await News.create({
          title,
          content,
          createdBy:
            req.user.id,
        });

      const students =
        await User.find({
          role: "student",
        });

      if (students.length > 0) {
        const notifications =
          students.map(
            (student) => ({
              userId:
                student._id,
              title:
                "خبر جديد",
              message: title,
              read: false,
            })
          );

        await Notification.insertMany(
          notifications
        );
      }

      res.status(201).json({
        message:
          "تم إضافة الخبر بنجاح",
        news,
      });
    } catch (error) {
      console.error(
        "Create news error:",
        error
      );

      res.status(500).json({
        message:
          "تعذر إضافة الخبر",
      });
    }
  }
);

// DELETE NEWS - ADMIN

app.delete(
  "/api/news/:id",
  auth,
  async (req, res) => {
    try {
      if (req.user.role !== "admin") {
        return res.status(403).json({
          message:
            "حذف الأخبار متاح للمدير فقط",
        });
      }

      const news =
        await News.findById(
          req.params.id
        );

      if (!news) {
        return res.status(404).json({
          message:
            "الخبر غير موجود",
        });
      }

      await News.findByIdAndDelete(
        req.params.id
      );

      res.json({
        message:
          "تم حذف الخبر بنجاح",
      });
    } catch (error) {
      console.error(
        "Delete news error:",
        error
      );

      res.status(500).json({
        message:
          "تعذر حذف الخبر",
      });
    }
  }
);

// ==================================================
// NOTIFICATIONS
// ==================================================

app.get(
  "/api/notifications",
  auth,
  async (req, res) => {
    try {
      const notifications =
        await Notification.find({
          userId:
            req.user.id,
        }).sort({
          createdAt: -1,
        });

      res.json(notifications);
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر تحميل الإشعارات",
      });
    }
  }
);

app.put(
  "/api/notifications/:id/read",
  auth,
  async (req, res) => {
    try {
      const notification =
        await Notification.findOne({
          _id: req.params.id,
          userId:
            req.user.id,
        });

      if (!notification) {
        return res.status(404).json({
          message:
            "الإشعار غير موجود",
        });
      }

      notification.read = true;

      await notification.save();

      res.json({
        message:
          "تم تحديد الإشعار كمقروء",
      });
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر تحديث الإشعار",
      });
    }
  }
);

// ==================================================
// QUESTIONS
// ==================================================

app.get(
  "/api/questions",
  auth,
  async (req, res) => {
    try {
      let questions;

      if (
        req.user.role ===
        "student"
      ) {
        questions =
          await Question.find({
            studentId:
              req.user.id,
          })
            .populate(
              "studentId",
              "name username"
            )
            .sort({
              createdAt: -1,
            });
      } else {
        questions =
          await Question.find()
            .populate(
              "studentId",
              "name username"
            )
            .sort({
              createdAt: -1,
            });
      }

      res.json(questions);
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر تحميل الأسئلة",
      });
    }
  }
);

// STUDENT SEND QUESTION

app.post(
  "/api/questions",
  auth,
  async (req, res) => {
    try {
      if (
        req.user.role !==
        "student"
      ) {
        return res.status(403).json({
          message:
            "إرسال الأسئلة متاح للطلاب فقط",
        });
      }

      const questionText =
        String(
          req.body.question || ""
        ).trim();

      if (!questionText) {
        return res.status(400).json({
          message:
            "السؤال مطلوب",
        });
      }

      const newQuestion =
        await Question.create({
          studentId:
            req.user.id,
          question:
            questionText,
        });

      const staff =
        await User.find({
          role: {
            $in: [
              "admin",
              "teacher",
            ],
          },
        });

      if (staff.length > 0) {
        const notifications =
          staff.map(
            (user) => ({
              userId:
                user._id,
              title:
                "سؤال جديد",
              message:
                "قام أحد الطلاب بإرسال سؤال جديد",
              read: false,
            })
          );

        await Notification.insertMany(
          notifications
        );
      }

      res.status(201).json({
        message:
          "تم إرسال السؤال",
        question:
          newQuestion,
      });
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر إرسال السؤال",
      });
    }
  }
);

// ANSWER QUESTION

app.put(
  "/api/questions/:id",
  auth,
  async (req, res) => {
    try {
      if (
        req.user.role !==
          "teacher" &&
        req.user.role !==
          "admin"
      ) {
        return res.status(403).json({
          message:
            "الرد متاح للمدرس والمدير فقط",
        });
      }

      const answer = String(
        req.body.answer || ""
      ).trim();

      if (!answer) {
        return res.status(400).json({
          message:
            "الإجابة مطلوبة",
        });
      }

      const question =
        await Question.findById(
          req.params.id
        );

      if (!question) {
        return res.status(404).json({
          message:
            "السؤال غير موجود",
        });
      }

      question.answer = answer;
      question.answered = true;

      await question.save();

      await Notification.create({
        userId:
          question.studentId,
        title:
          "تم الرد على سؤالك",
        message: answer,
        read: false,
      });

      res.json({
        message:
          "تم الرد على السؤال",
      });
    } catch (error) {
      console.error(error);

      res.status(500).json({
        message:
          "تعذر الرد على السؤال",
      });
    }
  }
);

// ==================================================
// CHANGE PASSWORD
// ==================================================

app.put(
  "/api/auth/password",
  auth,
  async (req, res) => {
    try {
      const currentPassword =
        String(
          req.body.currentPassword || ""
        );

      const newPassword =
        String(
          req.body.newPassword || ""
        );

      if (
        !currentPassword ||
        !newPassword
      ) {
        return res.status(400).json({
          message:
            "كلمة المرور الحالية والجديدة مطلوبتان",
        });
      }

      if (newPassword.length < 6) {
        return res.status(400).json({
          message:
            "كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل",
        });
      }

      const user =
        await User.findById(
          req.user.id
        );

      if (!user) {
        return res.status(404).json({
          message:
            "المستخدم غير موجود",
        });
      }

      const valid =
        await bcrypt.compare(
          currentPassword,
          user.password
        );

      if (!valid) {
        return res.status(400).json({
          message:
            "كلمة المرور الحالية غير صحيحة",
        });
      }

      user.password =
        await bcrypt.hash(
          newPassword,
          10
        );

      await user.save();

      res.json({
        message:
          "تم تغيير كلمة المرور بنجاح",
      });
    } catch (error) {
      console.error(
        "Change password error:",
        error
      );

      res.status(500).json({
        message:
          "تعذر تغيير كلمة المرور",
      });
    }
  }
);

// ==================================================
// START SERVER
// ==================================================

async function startServer() {
  try {
    await mongoose.connect(
      process.env.MONGO_URI
    );

    console.log(
      "MongoDB Connected Successfully"
    );

    app.listen(PORT, () => {
      console.log(
        `Server running on http://localhost:${PORT}`
      );
    });
  } catch (error) {
    console.error(
      "MongoDB connection error:",
      error.message
    );
  }
}

startServer();