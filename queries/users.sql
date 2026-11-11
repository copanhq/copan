-- name: CreateUser :one
INSERT INTO users (email, name, password_hash, role) VALUES (@email, @name, @password_hash, @role)
RETURNING id, email, name, role, disabled, created_at, last_login_at;

-- name: UserByEmail :one
SELECT * FROM users WHERE email = @email;

-- name: UserByID :one
SELECT * FROM users WHERE id = @id;

-- name: ListUsers :many
SELECT id, email, name, role, disabled, created_at, last_login_at FROM users ORDER BY email;

-- name: TouchUserLogin :exec
UPDATE users SET last_login_at = @at WHERE id = @id;

-- name: SetUserPassword :execrows
UPDATE users SET password_hash = @password_hash WHERE id = @id;

-- name: SetUserRole :execrows
UPDATE users SET role = @role WHERE id = @id;

-- name: SetUserDisabled :execrows
UPDATE users SET disabled = @disabled WHERE id = @id;

-- name: DeleteUser :execrows
DELETE FROM users WHERE id = @id;

-- name: CountActiveAdmins :one
SELECT count(*) FROM users WHERE role = 'admin' AND NOT disabled;
