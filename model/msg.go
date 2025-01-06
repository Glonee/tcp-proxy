package model

type MessageBlock struct {
	UserName  string `json:"user_name"`
	ExpiredAt int64  `json:"expired_at"`
}
