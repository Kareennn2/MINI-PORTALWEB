const express = require("express");
const { ApolloServer, gql } = require("apollo-server-express");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const crypto = require("crypto");
const { exec } = require('child_process');
const path = require("path");

const app = express();
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));
app.use(express.static("public"));
// REMOVIDO: app.use('/uploads', express.static('uploads')); // VULNERABILIDAD DE SEGURIDAD

// Ruta principal redirige al login
app.get('/', (req, res) => {
    res.sendFile(__dirname + '/public/login.html');
});

// Función para obtener usuario desde token
function getUserFromToken(token) {
    if (!token) return null;
    const users = JSON.parse(fs.readFileSync("usuarios.json"));
    for (const usuario in users) {
        if (users[usuario].token === token) {
            return usuario;
        }
    }
    return null;
}


// ==================
// ESQUEMA GRAPHQL
// ==================
const typeDefs = gql`
  type Query {
    login(usuario: String!, password: String!): LoginResult
    adminLogin(password: String!): AdminResult
    listarPDFs: [PDFInfo]
    listarUsuarios: [UsuarioInfo]
    listarTodosPDFs: [PDFGlobalInfo]
  }

  type Mutation {
    registrarUsuario(usuario: String!, password: String!): String
    subirPDF(nombre: String!, contenido: String!): String
    verificarPDF(nombre: String!, contenido: String): ResultadoPDF
    descargarPDF(nombre: String!): DescargaPDF
    ocultarCarpeta(usuario: String!): String
    mostrarCarpeta(usuario: String!): String
  }

  type LoginResult {
    mensaje: String
    token: String
  }

  type ResultadoPDF {
    mensaje: String
    hash: String
  }

  type PDFInfo {
    nombre: String
    hash: String
    fecha: String
    tamano: Int
    status: String
  }

  type DescargaPDF {
    mensaje: String
    contenido: String
  }

  type AdminResult {
    mensaje: String
    token: String
  }

  type UsuarioInfo {
    usuario: String
    password: String
    intentos: Int
    bloqueado: Boolean
  }

  type PDFGlobalInfo {
    usuario: String
    nombre: String
    hash: String
    fecha: String
    tamano: Int
    status: String
  }
`;
let sistemaBloqueadoHasta = 0;

// ==================
// RESOLVERS
// ==================
const resolvers = {
    Query: {


        login: (_, { usuario, password }) => {
            const ahora = Date.now();

            // 🔒 bloqueo del sistema (NO del usuario)
            if (ahora < sistemaBloqueadoHasta) {
                const segundos = Math.ceil((sistemaBloqueadoHasta - ahora) / 1000);
                return { mensaje: `⏳ Sistema bloqueado. Intenta de nuevo en ${segundos} segundo(s)`, token: null };
            }

            const users = JSON.parse(fs.readFileSync("usuarios.json"));

            if (!users[usuario]) {
                return { mensaje: "❌ El usuario no existe", token: null };
            }

            const valido = bcrypt.compareSync(password, users[usuario].password);

            if (!valido) {
                users[usuario].intentos += 1;

                // 🔴 3 intentos fallidos → bloqueo del sistema
                if (users[usuario].intentos >= 3) {
                    users[usuario].intentos = 0;

                    // bloqueo del sistema por 5 minutos
                    sistemaBloqueadoHasta = Date.now() + 300000;

                    fs.writeFileSync("usuarios.json", JSON.stringify(users, null, 2));

                    return { mensaje: "⏳ Sistema bloqueado 5 minutos por seguridad", token: null };
                }

                const restantes = 3 - users[usuario].intentos;
                fs.writeFileSync("usuarios.json", JSON.stringify(users, null, 2));

                return { mensaje: `❌ Contraseña incorrecta. Te quedan ${restantes} intento(s)`, token: null };
            }

            // ✅ login correcto
            users[usuario].intentos = 0;
            const token = crypto.randomBytes(16).toString('hex');
            users[usuario].token = token;
            fs.writeFileSync("usuarios.json", JSON.stringify(users, null, 2));

            return { mensaje: "✅ Login exitoso", token: token };
        },

        adminLogin: (_, { password }) => {
            // Contraseña admin hardcoded para simplicidad
            if (password === "admin123") {
                return { mensaje: "✅ Admin login exitoso", token: "admin" };
            } else {
                return { mensaje: "❌ Contraseña admin incorrecta", token: null };
            }
        },

        listarPDFs: (_, __, context) => {
            const usuario = getUserFromToken(context.token);
            if (!usuario) return [];

            const ruta = `./registros/${usuario}.txt`;
            if (!fs.existsSync(ruta)) return [];

            const lineas = fs.readFileSync(ruta, "utf8").split("\n").filter(l => l.trim());
            return lineas.map(linea => {
                const partes = linea.split(":");
                return {
                    nombre: partes[0],
                    hash: partes[1],
                    fecha: partes[2],
                    tamano: parseInt(partes[3]),
                    status: partes[4] || "uploaded"
                };
            });
        },

        listarUsuarios: (_, __, context) => {
            if (!context.token || context.token !== "admin") return [];
            const users = JSON.parse(fs.readFileSync("usuarios.json"));
            return Object.keys(users).map(usuario => ({
                usuario,
                password: users[usuario].password,
                intentos: users[usuario].intentos,
                bloqueado: users[usuario].bloqueado
            }));
        },

        listarTodosPDFs: (_, __, context) => {
            if (!context.token || context.token !== "admin") return [];
            const registrosDir = "./registros";
            if (!fs.existsSync(registrosDir)) return [];
            const archivos = fs.readdirSync(registrosDir);
            let todosPDFs = [];
            archivos.forEach(archivo => {
                if (archivo.endsWith(".txt")) {
                    const usuario = archivo.replace(".txt", "");
                    const ruta = path.join(registrosDir, archivo);
                    const lineas = fs.readFileSync(ruta, "utf8").split("\n").filter(l => l.trim());
                    lineas.forEach(linea => {
                        const partes = linea.split(":");
                        todosPDFs.push({
                            usuario,
                            nombre: partes[0],
                            hash: partes[1],
                            fecha: partes[2],
                            tamano: parseInt(partes[3]),
                            status: partes[4] || "uploaded"
                        });
                    });
                }
            });
            return todosPDFs;
        },

    },

    Mutation: {

        descargarPDF: (_, { nombre }, context) => {
            const usuario = getUserFromToken(context.token);
            if (!usuario) return { mensaje: "❌ No autorizado", contenido: null };

            const archivoPath = `./uploads/${usuario}/${nombre}`;
            if (!fs.existsSync(archivoPath)) {
                return { mensaje: "❌ Archivo no disponible", contenido: null };
            }

            const buffer = fs.readFileSync(archivoPath);
            const base64 = buffer.toString("base64");
            return { mensaje: "✅ Descargado", contenido: base64 };
        },

        registrarUsuario: (_, { usuario, password }) => {
            let users = {};

            if (fs.existsSync("usuarios.json")) {
                users = JSON.parse(fs.readFileSync("usuarios.json"));
            }

            if (users[usuario]) {
                return "❌ El usuario ya existe";
            }

            const hashPassword = bcrypt.hashSync(password, 10);

            users[usuario] = {
                password: hashPassword,
                intentos: 0,
                bloqueado: false
            };

            fs.writeFileSync("usuarios.json", JSON.stringify(users, null, 2));

            return "✅ Usuario registrado correctamente";
        },

        subirPDF: (_, { nombre, contenido }, context) => {
            const usuario = getUserFromToken(context.token);
            if (!usuario) return "❌ No autorizado";

            const buffer = Buffer.from(contenido, "base64");

            if (buffer.length > 1024 * 1024) {
                return "El archivo supera 1MB";
            }

            const hash = crypto
                .createHash("sha256")
                .update(buffer)
                .digest("hex");

            // Guardar archivo físicamente
            const carpetaUsuario = `./uploads/${usuario}`;
            if (!fs.existsSync("./uploads")) fs.mkdirSync("./uploads");
            if (!fs.existsSync(carpetaUsuario)) {
                fs.mkdirSync(carpetaUsuario);
            }
            fs.writeFileSync(`${carpetaUsuario}/${nombre}`, buffer);

            // Registrar en archivo de usuario
            const ruta = `./registros/${usuario}.txt`;
            if (!fs.existsSync("./registros")) fs.mkdirSync("./registros");
            const fecha = new Date().toISOString();
            const tamano = buffer.length;
            fs.appendFileSync(ruta, `${nombre}:${hash}:${fecha}:${tamano}:uploaded\n`);

            return "Guardado correctamente";
        },

        verificarPDF: (_, { nombre, contenido }, context) => {
            const usuario = getUserFromToken(context.token);
            if (!usuario) return { mensaje: "❌ No autorizado", hash: null };

            // Obtener hash del contenido proporcionado o del archivo guardado
            let hashNuevo;
            if (contenido) {
                // Si se proporciona contenido, calcular hash del contenido enviado
                const buffer = Buffer.from(contenido, "base64");
                hashNuevo = crypto
                    .createHash("sha256")
                    .update(buffer)
                    .digest("hex");
            } else {
                // Si no se proporciona contenido, leer del archivo guardado
                const archivoPath = `./uploads/${usuario}/${nombre}`;
                if (!fs.existsSync(archivoPath)) {
                    return { mensaje: "❌ Archivo no disponible", hash: null };
                }
                const buffer = fs.readFileSync(archivoPath);
                hashNuevo = crypto
                    .createHash("sha256")
                    .update(buffer)
                    .digest("hex");
            }

            // Comparar con el hash registrado
            const ruta = `./registros/${usuario}.txt`;
            if (!fs.existsSync(ruta)) {
                return { mensaje: "❌ Archivo no disponible", hash: null };
            }

            const lineas = fs.readFileSync(ruta, "utf8").split("\n");
            const registro = lineas.find(l => l.startsWith(nombre + ":"));

            if (!registro) {
                return { mensaje: "❌ Archivo no disponible", hash: null };
            }

            const hashOriginal = registro.split(":")[1];

            if (hashNuevo === hashOriginal) {
                // Update status to verified
                const lineas = fs.readFileSync(ruta, "utf8").split("\n");
                const updatedLineas = lineas.map(linea => {
                    if (linea.startsWith(nombre + ":")) {
                        const partes = linea.split(":");
                        partes[4] = "verified";
                        return partes.join(":");
                    }
                    return linea;
                });
                fs.writeFileSync(ruta, updatedLineas.join("\n"));
                return {
                    mensaje: "✅ NO ALTERADO",
                    hash: hashNuevo
                };
            } else {
                // Update status to altered
                const lineas = fs.readFileSync(ruta, "utf8").split("\n");
                const updatedLineas = lineas.map(linea => {
                    if (linea.startsWith(nombre + ":")) {
                        const partes = linea.split(":");
                        partes[4] = "altered";
                        return partes.join(":");
                    }
                    return linea;
                });
                fs.writeFileSync(ruta, updatedLineas.join("\n"));
                return {
                    mensaje: "❌ Archivo alterado",
                    hash: hashNuevo
                };
            }
        },

        ocultarCarpeta: (_, { usuario }, context) => {
            // Solo admin puede ocultar carpetas
            if (!context.token || context.token !== "admin") return "❌ No autorizado";
            const carpeta = `./uploads/${usuario}`;
            if (!fs.existsSync(carpeta)) return "❌ Carpeta no existe";
            exec(`attrib +h "${carpeta}"`, (err) => {
                if (err) return "❌ Error ocultando carpeta";
            });
            return "✅ Carpeta oculta";
        },

        mostrarCarpeta: (_, { usuario }, context) => {
            // Solo admin puede mostrar carpetas
            if (!context.token || context.token !== "admin") return "❌ No autorizado";
            const carpeta = path.resolve(`./uploads/${usuario}`);
            if (!fs.existsSync(carpeta)) return "❌ Carpeta no existe";
            exec(`start "" "${carpeta}"`, (err) => {
                if (err) return "❌ Error mostrando carpeta";
            });
            return "✅ Carpeta abierta en explorador";
        }

    }


};

// ==================
// SERVIDOR
// ==================
async function start() {
    const server = new ApolloServer({
        typeDefs,
        resolvers,
        context: ({ req }) => {
            const token = req.headers.authorization || req.headers['authorization'] || req.headers['token'];
            return { token };
        }
    });
    await server.start();
    server.applyMiddleware({ app });

    app.listen(4000, () => {
        console.log("🚀 Servidor GraphQL activo en http://localhost:4000/graphql");
    });
}

start();
