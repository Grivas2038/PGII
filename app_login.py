import tkinter as tk
from tkinter import messagebox, simpledialog
import sqlite3
import hashlib
import secrets
import os

#CONFIGURACIÓN Inicial de la base de datos

DB_NAME = "sistema_local.db"

def init_db():
    """Inicializa la base de datos y crea las tablas si no existen."""
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    
    c.execute('''CREATE TABLE IF NOT EXISTS usuarios (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    rol TEXT NOT NULL,
                    token_recuperacion TEXT
                )''')
    
    conn.commit()
    conn.close()


def generate_salt():
    return secrets.token_hex(16)

def hash_password(password, salt):
    """Crea un hash SHA-256 de la contraseña + salt"""
    combo = password + salt
    return hashlib.sha256(combo.encode('utf-8')).hexdigest()

class AuthSystem:
    def __init__(self):
        self.current_user = None 
        init_db()

    def registrar(self, email, password, rol_forzado=None):
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        
        c.execute("SELECT id FROM usuarios WHERE email = ?", (email,))
        if c.fetchone():
            conn.close()
            return False, "El usuario ya existe."
        
        rol = "user"
        if rol_forzado:
            rol = rol_forzado
        else:
            c.execute("SELECT count(*) FROM usuarios")
            if c.fetchone()[0] == 0:
                rol = "admin" 

        salt = generate_salt()
        p_hash = hash_password(password, salt)
        
        try:
            c.execute("INSERT INTO usuarios (email, password_hash, salt, rol) VALUES (?, ?, ?, ?)",
                      (email, p_hash, salt, rol))
            conn.commit()
            return True, f"Usuario registrado como '{rol}'."
        except Exception as e:
            return False, str(e)
        finally:
            conn.close()

    def login(self, email, password):
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute("SELECT id, email, password_hash, salt, rol FROM usuarios WHERE email = ?", (email,))
        user = c.fetchone()
        conn.close()

        if not user:
            return False, "Credenciales inválidas." 
        
        stored_hash = user[2]
        stored_salt = user[3]
        
        attempt_hash = hash_password(password, stored_salt)
        
        if attempt_hash == stored_hash:
            self.current_user = {'id': user[0], 'email': user[1], 'rol': user[4]}
            return True, "Login exitoso."
        else:
            return False, "Credenciales inválidas."

    def solicitar_recuperacion(self, email):
        """Simula el envío de email generando un token"""
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute("SELECT id FROM usuarios WHERE email = ?", (email,))
        user = c.fetchone()
        
        if user:
            token = secrets.token_hex(4) 
            c.execute("UPDATE usuarios SET token_recuperacion = ? WHERE email = ?", (token, email))
            conn.commit()
            conn.close()

            return True, f"[SIMULACIÓN EMAIL] Tu código es: {token}"
        
        conn.close()
        return True, "Si el correo existe, se enviaron instrucciones."

    def cambiar_clave(self, email, token, nueva_pass):
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute("SELECT id FROM usuarios WHERE email = ? AND token_recuperacion = ?", (email, token))
        user = c.fetchone()
        
        if not user:
            conn.close()
            return False, "Token inválido o usuario incorrecto."
        
        new_salt = generate_salt()
        new_hash = hash_password(nueva_pass, new_salt)
        
        c.execute("UPDATE usuarios SET password_hash = ?, salt = ?, token_recuperacion = NULL WHERE id = ?", 
                  (new_hash, new_salt, user[0]))
        conn.commit()
        conn.close()
        return True, "Contraseña actualizada exitosamente."

    def admin_crear_usuario(self, email, password, rol):
        if not self.current_user or self.current_user['rol'] != 'admin':
            return False, "No autorizado."
        return self.registrar(email, password, rol_forzado=rol)

    def logout(self):
        self.current_user = None

#INTERFAZ GRÁFICA 

class LoginApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.auth = AuthSystem()
        self.title("Sistema de Login")
        self.geometry("400x500")
        self.configure(bg="#f0f0f0")
        
        self.container = tk.Frame(self, bg="#f0f0f0")
        self.container.pack(fill="both", expand=True, padx=20, pady=20)
        
        self.show_login_screen()

    def clear_screen(self):
        for widget in self.container.winfo_children():
            widget.destroy()

    def show_login_screen(self):
        self.clear_screen()
        tk.Label(self.container, text="Iniciar Sesión", font=("Arial", 18, "bold"), bg="#f0f0f0").pack(pady=20)
        
        tk.Label(self.container, text="Email:", bg="#f0f0f0").pack(anchor="w")
        email_entry = tk.Entry(self.container)
        email_entry.pack(fill="x", pady=5)
        
        tk.Label(self.container, text="Contraseña:", bg="#f0f0f0").pack(anchor="w")
        pass_entry = tk.Entry(self.container, show="*")
        pass_entry.pack(fill="x", pady=5)
        
        def do_login():
            success, msg = self.auth.login(email_entry.get(), pass_entry.get())
            if success:
                self.show_dashboard()
            else:
                messagebox.showerror("Error", msg)

        tk.Button(self.container, text="Entrar", command=do_login, bg="#007bff", fg="white", height=2).pack(fill="x", pady=20)
        
        tk.Button(self.container, text="Registrarse", command=self.show_register_screen, bg="#f0f0f0", borderwidth=0, fg="blue").pack()
        tk.Button(self.container, text="Olvidé mi clave", command=self.show_recover_screen, bg="#f0f0f0", borderwidth=0, fg="gray").pack()

    def show_register_screen(self):
        self.clear_screen()
        tk.Label(self.container, text="Registro", font=("Arial", 18), bg="#f0f0f0").pack(pady=20)
        
        tk.Label(self.container, text="Email:", bg="#f0f0f0").pack(anchor="w")
        email_entry = tk.Entry(self.container)
        email_entry.pack(fill="x", pady=5)
        
        tk.Label(self.container, text="Contraseña:", bg="#f0f0f0").pack(anchor="w")
        pass_entry = tk.Entry(self.container, show="*")
        pass_entry.pack(fill="x", pady=5)
        
        def do_register():
            success, msg = self.auth.registrar(email_entry.get(), pass_entry.get())
            if success:
                messagebox.showinfo("Éxito", msg)
                self.show_login_screen()
            else:
                messagebox.showerror("Error", msg)

        tk.Button(self.container, text="Crear Cuenta", command=do_register, bg="#28a745", fg="white").pack(fill="x", pady=20)
        tk.Button(self.container, text="Volver", command=self.show_login_screen).pack()

    def show_recover_screen(self):
        self.clear_screen()
        tk.Label(self.container, text="Recuperar Clave", font=("Arial", 16), bg="#f0f0f0").pack(pady=10)
        
        tk.Label(self.container, text="Email:", bg="#f0f0f0").pack(anchor="w")
        email_entry = tk.Entry(self.container)
        email_entry.pack(fill="x", pady=5)
        
        def send_code():
            success, msg = self.auth.solicitar_recuperacion(email_entry.get())
            messagebox.showinfo("Info", msg) 
            if success:
                self.show_reset_password_screen(email_entry.get())

        tk.Button(self.container, text="Enviar Código", command=send_code).pack(pady=10)
        tk.Button(self.container, text="Volver", command=self.show_login_screen).pack()

    def show_reset_password_screen(self, email):
        self.clear_screen()
        tk.Label(self.container, text="Cambiar Clave", font=("Arial", 16), bg="#f0f0f0").pack(pady=10)
        tk.Label(self.container, text=f"Usuario: {email}", bg="#f0f0f0", fg="gray").pack()

        tk.Label(self.container, text="Código Recibido:", bg="#f0f0f0").pack(anchor="w")
        token_entry = tk.Entry(self.container)
        token_entry.pack(fill="x", pady=5)

        tk.Label(self.container, text="Nueva Contraseña:", bg="#f0f0f0").pack(anchor="w")
        new_pass_entry = tk.Entry(self.container, show="*")
        new_pass_entry.pack(fill="x", pady=5)

        def do_reset():
            success, msg = self.auth.cambiar_clave(email, token_entry.get(), new_pass_entry.get())
            if success:
                messagebox.showinfo("Éxito", msg)
                self.show_login_screen()
            else:
                messagebox.showerror("Error", msg)

        tk.Button(self.container, text="Cambiar", command=do_reset).pack(pady=10)

    def show_dashboard(self):
        self.clear_screen()
        user = self.auth.current_user
        
        tk.Label(self.container, text="Bienvenido", font=("Arial", 20), bg="#f0f0f0").pack(pady=10)
        tk.Label(self.container, text=f"Email: {user['email']}", bg="#f0f0f0").pack()
        tk.Label(self.container, text=f"Rol: {user['rol']}", bg="#f0f0f0", font=("Arial", 10, "bold")).pack(pady=5)
        
        #Sección Admin

        if user['rol'] == 'admin':
            admin_frame = tk.LabelFrame(self.container, text="Panel Admin", bg="#e9ecef", padx=10, pady=10)
            admin_frame.pack(fill="x", pady=20)
            
            tk.Label(admin_frame, text="Crear Usuario Nuevo:", bg="#e9ecef").pack(anchor="w")
            new_u_email = tk.Entry(admin_frame)
            new_u_email.pack(fill="x")
            new_u_email.insert(0, "nuevo@user.com")
            
            new_u_pass = tk.Entry(admin_frame, show="*")
            new_u_pass.pack(fill="x")
            
            role_var = tk.StringVar(value="user")
            tk.Radiobutton(admin_frame, text="Usuario", variable=role_var, value="user", bg="#e9ecef").pack(anchor="w")
            tk.Radiobutton(admin_frame, text="Admin", variable=role_var, value="admin", bg="#e9ecef").pack(anchor="w")

            def admin_create():
                success, msg = self.auth.admin_crear_usuario(new_u_email.get(), new_u_pass.get(), role_var.get())
                if success: messagebox.showinfo("Admin", msg)
                else: messagebox.showerror("Error", msg)

            tk.Button(admin_frame, text="Crear Usuario", command=admin_create, bg="black", fg="white").pack(fill="x", pady=5)

        def do_logout():
            self.auth.logout()
            self.show_login_screen()

        tk.Button(self.container, text="Cerrar Sesión", command=do_logout, bg="#dc3545", fg="white").pack(side="bottom", fill="x")

if __name__ == "__main__":
    app = LoginApp()
    app.mainloop()