
import logger from '../config/logger.js';
import bcrypt from 'bcrypt';
import {db} from '../config/database.js';
import {users} from '../models/user.model.js';
import { eq } from 'drizzle-orm';

export const hashPassword = async (password) =>{
  try {
    return await bcrypt.hash(password,10);
  } catch (error) {
    logger.error(`Error hashing the password: ${error}`);
    throw new Error('Error hashing');
  }
};

export const createUser = async ({name,email,password,role = 'user'})=>{
  try {
    const existingUser = db.select().from(users).where(eq(users.email,email)).limit(1);
    if((await existingUser).length>0) throw new Error('User with this email already exists');

    const password_hash = await hashPassword(password);

    const [newUser] = await db
      .insert(users)
      .values({name,email,password: password_hash,role})
      .returning({id:users.id,name:users.name,email:users.email,role:users.role,created_at:users.created_at});

    logger.info(`User ${newUser.email} created successfully`);
    return newUser;
  } catch (e) {
    logger.error(`Error creating the user: ${e}`);
    throw e;
  }
};

export const authenticateUser = async ({email, password}) => {
  try {
    // Find user by email
    const [user] = await db.select().from(users).where(eq(users.email, email)).limit(1);
        
    if (!user) {
      throw new Error('Invalid email or password');
    }

    // Verify password
    const isPasswordValid = await bcrypt.compare(password, user.password);
        
    if (!isPasswordValid) {
      throw new Error('Invalid email or password');
    }

    // Return user without password
    // eslint-disable-next-line no-unused-vars
    const { password: _, ...userWithoutPassword } = user;
        
    logger.info(`User ${user.email} authenticated successfully`);
    return userWithoutPassword;
  } catch (e) {
    logger.error(`Error authenticating user: ${e.message}`);
    throw e;
  }
};
