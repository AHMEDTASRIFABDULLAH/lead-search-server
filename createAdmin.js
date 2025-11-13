const { createClient } = require("@supabase/supabase-js");
const bcrypt = require("bcryptjs");
require("dotenv").config();

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY // এখানে অবশ্যই Service Role Key
);

const createAdmin = async () => {
  const email = "admin@gmail.com";
  const password = "admin123";
  const hashedPassword = await bcrypt.hash(password, 10);

  const { data, error } = await supabase
    .from("profiles")
    .insert([{ email, password: hashedPassword, role: "admin" }]);

  if (error) console.log("Error:", error.message);
  else console.log("Admin created:", data);
};

createAdmin();
