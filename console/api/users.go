package api

import (
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	"github.com/distribution/distribution/v3/console/store"
	kremhubauth "github.com/distribution/distribution/v3/registry/auth/kremhub"
)

const minPasswordLen = 12

// ValidConsolePassword reports whether a password is one the console accepts.
func ValidConsolePassword(password string) bool {
	if len(password) < minPasswordLen {
		return false
	}
	var lower, upper, digit, symbol bool
	for _, r := range password {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			symbol = true
		}
	}
	return lower && upper && digit && symbol
}

func normalizeEmail(raw string) (string, bool) {
	email := strings.ToLower(strings.TrimSpace(raw))
	parsed, err := mail.ParseAddress(email)
	return email, err == nil && parsed.Address == email && len(email) <= 254
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.store.ListUsers(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	views := make([]userView, 0, len(users))
	for _, u := range users {
		views = append(views, toUserView(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": views})
}

func (h *Handler) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string     `json:"username"`
		Email       string     `json:"email"`
		DisplayName string     `json:"displayName"`
		Password    string     `json:"password"`
		Role        store.Role `json:"role"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if !usernamePattern.MatchString(req.Username) {
		writeError(w, http.StatusBadRequest, "username must be lowercase alphanumeric with ._- (2-64 chars)")
		return
	}
	// Console passwords are operator-chosen (non-generated), unlike registry secrets.
	if !ValidConsolePassword(req.Password) {
		writeError(w, http.StatusBadRequest, "password must be at least 12 characters and include upper, lower, number, and symbol")
		return
	}
	if req.Role == "" {
		req.Role = store.RoleDeveloper
	}
	if !req.Role.Valid() {
		writeError(w, http.StatusBadRequest, "role must be admin or developer")
		return
	}
	email := ""
	if strings.TrimSpace(req.Email) != "" {
		var ok bool
		email, ok = normalizeEmail(req.Email)
		if !ok {
			writeError(w, http.StatusBadRequest, "valid email is required")
			return
		}
	}
	if _, err := h.store.GetUserByUsername(r.Context(), req.Username); err == nil {
		writeError(w, http.StatusConflict, "username already exists")
		return
	}
	if _, err := h.store.GetCredentialByUsername(r.Context(), req.Username); err == nil {
		writeError(w, http.StatusConflict, "username already exists")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user := &store.ConsoleUser{
		Username:     req.Username,
		Email:        email,
		DisplayName:  req.DisplayName,
		Role:         req.Role,
		PasswordHash: string(hash),
	}
	if err := h.store.CreateUser(r.Context(), user); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.recordAudit(r, "", "operator_create", "", "success", "user="+user.ID+" role="+string(user.Role))
	writeJSON(w, http.StatusCreated, map[string]any{"user": toUserView(user)})
}

// handleUpdateMe lets the logged-in user change their own login id and
// display name — e.g. renaming the initial account right after login.
func (h *Handler) handleUpdateMe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    *string `json:"username"`
		DisplayName *string `json:"displayName"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	p := principalFrom(r)
	oldUsername := p.User.Username

	if req.Username != nil && *req.Username != p.User.Username {
		normalized := strings.ToLower(strings.TrimSpace(*req.Username))
		req.Username = &normalized
		if !usernamePattern.MatchString(normalized) {
			writeError(w, http.StatusBadRequest, "username must be lowercase alphanumeric with ._- (2-64 chars)")
			return
		}
		if _, err := h.store.GetUserByUsername(r.Context(), *req.Username); err == nil {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		if err := h.store.UpdateUserUsername(r.Context(), p.User.ID, *req.Username); err != nil {
			writeStoreError(w, err)
			return
		}
	}
	if req.DisplayName != nil {
		if err := h.store.UpdateUserDisplayName(r.Context(), p.User.ID, *req.DisplayName); err != nil {
			writeStoreError(w, err)
			return
		}
	}

	// Sessions stay valid (they reference the user id); just refresh the cache.
	h.sessions.InvalidateUser(p.User.ID)
	kremhubauth.Invalidate(oldUsername)

	user, err := h.store.GetUser(r.Context(), p.User.ID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": toUserView(user)})
}

func (h *Handler) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DisplayName *string     `json:"displayName"`
		Role        *store.Role `json:"role"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	if req.DisplayName == nil && req.Role == nil {
		writeError(w, http.StatusBadRequest, "displayName or role is required")
		return
	}
	if req.DisplayName != nil {
		if err := h.store.UpdateUserDisplayName(r.Context(), id, *req.DisplayName); err != nil {
			writeStoreError(w, err)
			return
		}
	}
	if req.Role != nil {
		if !req.Role.Valid() {
			writeError(w, http.StatusBadRequest, "role must be admin or developer")
			return
		}
		if err := h.store.UpdateUserRole(r.Context(), id, *req.Role); err != nil {
			if errors.Is(err, store.ErrLastAdmin) {
				writeError(w, http.StatusConflict, "cannot demote the last admin")
				return
			}
			writeStoreError(w, err)
			return
		}
		h.sessions.InvalidateUser(id)
		if changed, err := h.store.GetUser(r.Context(), id); err == nil {
			kremhubauth.Invalidate(changed.Username)
		}
		h.recordAudit(r, "", "role_change", "", "success", "user="+id+" role="+string(*req.Role))
	}
	user, err := h.store.GetUser(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": toUserView(user)})
}

func (h *Handler) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	id := r.PathValue("id")
	if id == p.User.ID {
		writeError(w, http.StatusBadRequest, "cannot delete yourself")
		return
	}
	n, err := h.store.CountUsers(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if n <= 1 {
		writeError(w, http.StatusBadRequest, "cannot delete the last user")
		return
	}
	user, err := h.store.GetUser(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := h.store.DeleteUser(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			writeError(w, http.StatusConflict, "cannot delete the last admin")
			return
		}
		writeStoreError(w, err)
		return
	}
	h.sessions.RevokeUserSessions(r.Context(), id, "")
	kremhubauth.Invalidate(user.Username) // docker logins with this account end too
	h.recordAudit(r, "", "operator_delete", "", "success", "user="+id)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// confirmPassword checks the password of the signed-in account again, before
// something a borrowed session must not be able to do. It answers the request
// and returns nil when the password is wrong. The session may carry an older
// copy of the account, so this reads it fresh.
func (h *Handler) confirmPassword(w http.ResponseWriter, r *http.Request, password string) *store.ConsoleUser {
	user, err := h.store.GetUser(r.Context(), principalFrom(r).User.ID)
	if err != nil {
		writeStoreError(w, err)
		return nil
	}
	if user.PasswordHash == "" {
		writeError(w, http.StatusConflict, "this account signs in through single sign-on and has no password")
		return nil
	}
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) != nil {
		writeError(w, http.StatusForbidden, "current password is incorrect")
		return nil
	}
	return user
}

func (h *Handler) handleChangeMyPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	p := principalFrom(r)
	user := h.confirmPassword(w, r, req.Current)
	if user == nil {
		return
	}
	if !ValidConsolePassword(req.New) {
		writeError(w, http.StatusBadRequest, "password must be at least 12 characters and include upper, lower, number, and symbol")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.New), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.store.UpdateUserPassword(r.Context(), user.ID, string(hash), user.PasswordHash); err != nil {
		if errors.Is(err, store.ErrStalePassword) {
			writeError(w, http.StatusConflict, "the password was changed somewhere else at the same time; sign in again")
			return
		}
		writeStoreError(w, err)
		return
	}
	// Kill every other session for this user; the current one stays valid.
	if err := h.sessions.RevokeUserSessions(r.Context(), p.User.ID, p.Session.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Drop the current session's cached user snapshot too, so the next
	// request (e.g. /api/auth/me) sees must_change_password cleared.
	h.sessions.InvalidateUser(p.User.ID)
	kremhubauth.Invalidate(user.Username)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
