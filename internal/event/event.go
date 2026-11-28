package event

import "time"

type Event struct {
	TS     time.Time
	Host   string
	Source string
	Action string
	Raw    string
	Fields map[string]string
}
