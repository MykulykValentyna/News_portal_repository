const express = require('express');
const mysql = require('mysql2/promise');
const bodyParser = require('body-parser');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const SERVER_PORT = 3000;
const ROUNDS = 10; 
let dbPool;
const JWT_SECRET = 'YOUR_SUPER_SECRET_KEY_12345';

const dbCreds = {
    host: 'localhost',
    user: 'root',
    password: 'Mik_8_lik13_',
    database: 'news_portal'
};

async function initializeDB() {
    try {
        const tempConn = await mysql.createConnection({
            host: dbCreds.host,
            user: dbCreds.user,
            password: dbCreds.password,
        });
        await tempConn.query(`CREATE DATABASE IF NOT EXISTS ${dbCreds.database}`);
        await tempConn.end();
        dbPool = mysql.createPool(dbCreds);
        console.log('Успішне підключення до MySQL та створення пулу.');
        const sqlScript = fs.readFileSync(path.join(__dirname, 'news_portal.sql'), 'utf-8');
        const statements = sqlScript.split(';').filter(s => s.trim().length > 0);
        for (const statement of statements) {
            try {
                await dbPool.execute(statement); 
            } catch (stmtError) {
                if (!stmtError.message.includes('already exists')) { 
                    
                }
            }
        }
        console.log('Таблиці успішно ініціалізовано');
    } catch (error) {
        console.error('Помилка ініціалізації бази даних:', error.message);
        process.exit(1);
    }
}

function protect(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'Авторизаційний токен не надано' });
    }
    const token = authHeader.split(' ')[1];
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded; 
        next();
    } catch (err) {
        return res.status(403).json({ message: 'Недійсний або прострочений токен' });
    }
}

app.use(cors());
app.use(bodyParser.json({ limit: '50mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '50mb' }));

app.post('/api/register', async (req, res) => {
    const { username, email, password, full_name } = req.body;
    if (!username || !email || !password || !full_name) {
         return res.status(400).json({ message: 'Всі поля обов\'язкові' });
    }
    try {
        const [existing] = await dbPool.query(
            'SELECT id FROM authors WHERE username = ? OR email = ?',
            [username, email]
        );
        if (existing.length > 0) {
            return res.status(409).json({ message: 'Користувач з таким логіном або email вже існує' });
        }
        const passwordHash = await bcrypt.hash(password, ROUNDS);
        const [result] = await dbPool.query(
            'INSERT INTO authors (username, email, passwordHash, full_name) VALUES (?, ?, ?, ?)',
            [username, email, passwordHash, full_name]
        );
        const token = jwt.sign(
            { id: result.insertId, username: username },
            JWT_SECRET,
            { expiresIn: '1h' }
        );
        const newUser = {
            id: result.insertId,
            username,
            email,
            fullName: full_name,
            bio: '',
            avatar: null,
            token
        };
        res.status(201).json({ user: newUser, token, message: 'Реєстрація успішна' });
    } catch (error) {
        console.error('Помилка реєстрації:', error);
        res.status(500).json({ message: 'Помилка реєстрації', error: error.message });
    }
});

app.post('/api/login', async (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) {
        return res.status(400).json({ message: 'Логін та пароль є обов\'язковими' });
    }
    try {
        const [users] = await dbPool.query(
            'SELECT id, username, email, full_name, bio, avatar, passwordHash FROM authors WHERE username = ? OR email = ?',
            [username, username]
        );
        const user = users[0];
        if (!user) {
            return res.status(401).json({ message: 'Невірний логін/email або пароль' });
        }
        const isMatch = await bcrypt.compare(password, user.passwordHash);
        if (!isMatch) {
            return res.status(401).json({ message: 'Невірний логін/email або пароль' });
        }
        const token = jwt.sign(
            { id: user.id, username: user.username },
            JWT_SECRET,
            { expiresIn: '1h' }
        );
        const userData = {
            id: user.id,
            username: user.username,
            email: user.email,
            fullName: user.full_name,
            bio: user.bio,
            avatar: user.avatar,
            token
        };
        res.json({ user: userData, token, message: 'Вхід успішний' });
    } catch (error) {
        console.error('Помилка входу:', error);
        res.status(500).json({ message: 'Помилка входу', error: error.message });
    }
});

app.put('/api/profile/:id', protect, async (req, res) => {
    const { full_name, bio, avatar } = req.body;
    const authorId = parseInt(req.params.id);

    if (req.user.id !== authorId) {
        return res.status(403).json({ message: 'Недостатньо прав для зміни профілю' });
    }
    if (!full_name) {
        return res.status(400).json({ message: 'Поле "Повне ім\'я" є обов\'язковим.' });
    }
    try {
        const [result] = await dbPool.query(
            'UPDATE authors SET full_name = ?, bio = ?, avatar = ? WHERE id = ?',
            [full_name, bio, avatar, authorId]
        );
        
        if (result.affectedRows === 0) {
             return res.status(200).json({ message: 'Профіль успішно оновлено (без змін)' });
        }
        res.status(200).json({ message: 'Профіль успішно оновлено' });
    } catch (error) {
        console.error('Помилка MySQL під час оновлення профілю:', error);
        res.status(500).json({ message: `Помилка оновлення профілю: ${error.message}` });
    }
});

app.put('/api/password/:id', protect, async (req, res) => {
    const { current_password, new_password } = req.body;
    const authorId = parseInt(req.params.id);
    if (req.user.id !== authorId) {
        return res.status(403).json({ message: 'Недостатньо прав для зміни пароля іншого користувача' });
    }

    if (!current_password || !new_password) {
        return res.status(400).json({ message: 'Поточний та новий паролі є обов\'язковими' });
    }
    if (new_password.length < 6) {
        return res.status(400).json({ message: 'Новий пароль повинен містити мінімум 6 символів' });
    }
    try {
        const [users] = await dbPool.query('SELECT passwordHash FROM authors WHERE id = ?', [authorId]);
        const user = users[0];
        
        const isCurrentPasswordValid = await bcrypt.compare(current_password, user.passwordHash);
        if (!isCurrentPasswordValid) {
            return res.status(403).json({ message: 'Неправильний поточний пароль' });
        }
        
        const isNewPasswordSame = await bcrypt.compare(new_password, user.passwordHash);
        if (isNewPasswordSame) {
            return res.status(400).json({ message: 'Новий пароль не може співпадати з поточним' });
        }

        const newPasswordHash = await bcrypt.hash(new_password, ROUNDS);
        await dbPool.query('UPDATE authors SET passwordHash = ? WHERE id = ?', [newPasswordHash, authorId]);
        
        res.json({ message: 'Пароль успішно змінено' });
    } catch (error) {
        console.error('Помилка зміни пароля:', error);
        res.status(500).json({ message: 'Помилка зміни пароля', error: error.message });
    }
});

app.delete('/api/profile/:id', protect, async (req, res) => {
    const authorId = parseInt(req.params.id);
    if (req.user.id !== authorId) {
        return res.status(403).json({ message: 'Недостатньо прав для видалення цього профілю' });
    }
    try {
        const [result] = await dbPool.query('DELETE FROM authors WHERE id = ?', [authorId]);
        if (result.affectedRows === 0) {
            return res.status(404).json({ message: 'Користувач не знайдений' });
        }
        res.status(200).json({ message: 'Обліковий запис успішно видалено' });
    } catch (error) {
        console.error('Помилка видалення профілю:', error);
        res.status(500).json({ message: 'Помилка видалення облікового запису', error: error.message });
    }
});

app.get('/api/articles', async (req, res) => {
    try {
        const query = `
            SELECT a.*, au.full_name AS author_name, au.avatar AS author_avatar, DATE_FORMAT(a.created_at, "%d.%m.%Y") as created_at
            FROM articles a
            JOIN authors au ON a.author_id = au.id
            WHERE a.status = 'published'
            ORDER BY a.created_at DESC
        `;
        const [articles] = await dbPool.query(query);
        res.json(articles);
    } catch (error) {
        console.error('Помилка отримання статей:', error);
        res.status(500).json({ message: 'Помилка отримання статей', error: error.message });
    }
});

app.get('/api/article/:id', async (req, res) => {
    const articleId = req.params.id;
    try {
        await dbPool.query('UPDATE articles SET views = views + 1 WHERE id = ?', [articleId]);
        const query = `
            SELECT a.*, au.full_name AS author_name, au.bio AS author_bio, au.avatar AS author_avatar, DATE_FORMAT(a.created_at, "%d.%m.%Y") as created_at
            FROM articles a
            JOIN authors au ON a.author_id = au.id
            WHERE a.id = ? AND a.status = 'published'
        `;
        const [articles] = await dbPool.query(query, [articleId]);
        if (articles.length === 0) {
            return res.status(404).json({ message: 'Стаття не знайдена або не опублікована' });
        }
        res.json(articles[0]);
    } catch (error) {
        console.error('Помилка отримання статті:', error);
        res.status(500).json({ message: 'Помилка отримання статті', error: error.message });
    }
});

app.get('/api/author/articles/:authorId', async (req, res) => {
    const authorId = parseInt(req.params.authorId);
    const authHeader = req.headers.authorization;
    let isOwner = false;
    if (authHeader && authHeader.startsWith('Bearer ')) {
        const token = authHeader.split(' ')[1];
        try {
            const decoded = jwt.verify(token, JWT_SECRET);
            if (decoded.id === authorId) {
                isOwner = true;
            }
        } catch (err) {
        }
    }
    const statusCondition = isOwner ? 'a.author_id = ?' : 'a.author_id = ? AND a.status = "published"';
    try {
        const [articles] = await dbPool.query(
            `SELECT id, title, category, status, views, author_id, excerpt, featured_image, DATE_FORMAT(created_at, "%d.%m.%Y") as created_at FROM articles a WHERE ${statusCondition} ORDER BY created_at DESC`,
            [authorId]
        );
        if (articles.length === 0 && !isOwner) {
            return res.status(200).json([]);
        }
        res.json(articles);
    } catch (error) {
        console.error('Помилка отримання статей автора:', error);
        res.status(500).json({ message: 'Помилка отримання статей автора', error: error.message });
    }
});


app.get('/api/author/:id', async (req, res) => {
    try {
        const [users] = await dbPool.query(
            'SELECT id, username, email, full_name, bio, avatar FROM authors WHERE id = ?',
            [req.params.id]
        );
        const author = users[0];
        if (!author) {
            return res.status(404).json({ message: 'Автор не знайдений' });
        }
        author.fullName = author.full_name;
        delete author.full_name;
        res.json(author);
    } catch (error) {
        console.error('Помилка отримання автора:', error);
        res.status(500).json({ message: 'Помилка сервера', error: error.message });
    }
});

app.get('/api/article/edit/:id', protect, async (req, res) => {
    try {
        const [articles] = await dbPool.query('SELECT * FROM articles WHERE id = ?', [req.params.id]);
        if (articles.length === 0) {
            return res.status(404).json({ message: 'Стаття не знайдена' });
        }
        const article = articles[0];
        if (article.author_id !== req.user.id) {
            return res.status(403).json({ message: 'Недостатньо прав для редагування цієї статті' });
        }
        article.created_at = new Date(article.created_at).toLocaleDateString('uk-UA');
        res.json(article);
    } catch (error) {
        console.error('Помилка отримання статті для редагування:', error);
        res.status(500).json({ message: 'Помилка отримання статті для редагування', error: error.message });
    }
});

app.post('/api/article', protect, async (req, res) => {
    const { title, excerpt, category, featured_image, content, status, author_id } = req.body;
    if (req.user.id !== author_id) {
        return res.status(403).json({ message: 'Помилка авторизації: ID автора не відповідає токену' });
    }
    if (!title || !excerpt || !category || !content) {
         return res.status(400).json({ message: 'Відсутні обов\'язкові поля статті' });
    }
    try {
        const [result] = await dbPool.query(
            'INSERT INTO articles (title, excerpt, category, featured_image, content, status, author_id) VALUES (?, ?, ?, ?, ?, ?, ?)',
            [title, excerpt, category, featured_image, content, status, author_id]
        );
        res.status(201).json({ id: result.insertId, message: 'Статтю успішно додано' });
    } catch (error) {
        console.error('Помилка створення статті:', error);
        res.status(500).json({ message: 'Помилка створення статті', error: error.message });
    }
});

app.put('/api/article/:id', protect, async (req, res) => {
    const { title, excerpt, category, featured_image, content, status, author_id } = req.body;
    const articleId = req.params.id;
     if (!title || !excerpt || !category || !content || !author_id) {
         return res.status(400).json({ message: 'Відсутні обов\'язкові поля статті' });
    }
    if (req.user.id !== author_id) {
        return res.status(403).json({ message: 'Помилка авторизації: ID автора не відповідає токену' });
    }
    try {
        const [article] = await dbPool.query('SELECT author_id FROM articles WHERE id = ?', [articleId]);
        if (article.length === 0) {
            return res.status(404).json({ message: 'Стаття для оновлення не знайдена' });
        }
        if (article[0].author_id !== req.user.id) {
             return res.status(403).json({ message: 'Ви не маєте прав редагувати цю статтю' });
        }
        const [result] = await dbPool.query(
            'UPDATE articles SET title = ?, excerpt = ?, category = ?, featured_image = ?, content = ?, status = ? WHERE id = ?',
            [title, excerpt, category, featured_image, content, status, articleId]
        );
        if (result.affectedRows === 0) {
             return res.status(200).json({ message: 'Статтю успішно оновлено (без змін)' });
        }
        res.json({ message: 'Статтю успішно оновлено' });
    } catch (error) {
        console.error('Помилка оновлення статті:', error);
        res.status(500).json({ message: 'Помилка оновлення статті', error: error.message });
    }
});

app.delete('/api/article/:id', protect, async (req, res) => {
    const articleId = req.params.id;
    const authorId = parseInt(req.query.author_id); 
    if (!authorId) {
         return res.status(400).json({ message: 'ID автора є обов\'язковим для видалення' });
    }
    if (req.user.id !== authorId) {
        return res.status(403).json({ message: 'Недостатньо прав для видалення цієї статті' });
    }
    try {
        const [article] = await dbPool.query('SELECT author_id FROM articles WHERE id = ?', [articleId]);
        if (article.length === 0) {
            return res.status(404).json({ message: 'Стаття не знайдена' });
        }
        if (article[0].author_id !== authorId) {
            return res.status(403).json({ message: 'Ви не маєте прав видаляти цю статтю' });
        }
        const [result] = await dbPool.query('DELETE FROM articles WHERE id = ?', [articleId]);
        if (result.affectedRows === 0) {
             return res.status(404).json({ message: 'Стаття не знайдена (проблеми з видаленням)' });
        }
        res.json({ message: 'Статтю успішно видалено' });
    } catch (error) {
        console.error('Помилка видалення статті:', error);
        res.status(500).json({ message: 'Помилка видалення статті', error: error.message });
    }
});

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

initializeDB().then(() => {
    app.listen(SERVER_PORT, () => {
        console.log(`Сервер працює на http://localhost:${SERVER_PORT}`);
    });
});