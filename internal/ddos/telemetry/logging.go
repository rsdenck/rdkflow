package telemetry

import (
	"log"
	"os"
	"sync"
)

type Level string

const (
	LevelDebug Level = "debug"
	LevelInfo  Level = "info"
	LevelWarn  Level = "warn"
	LevelError Level = "error"
)

type Logger struct {
	mu    sync.Mutex
	logger *log.Logger
	level Level
}

var logger *Logger

func init() {
	logger = &Logger{
		logger: log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds),
		level: LevelInfo,
	}
}

func SetLevel(l Level) {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	logger.level = l
}

func Debug(format string, args ...interface{}) {
	logger.log(LevelDebug, format, args...)
}

func Info(format string, args ...interface{}) {
	logger.log(LevelInfo, format, args...)
}

func Warn(format string, args ...interface{}) {
	logger.log(LevelWarn, format, args...)
}

func Error(format string, args ...interface{}) {
	logger.log(LevelError, format, args...)
}

func (l *Logger) log(level Level, format string, args ...interface{}) {
	if level == LevelDebug && l.level != LevelDebug {
		return
	}
	msg := format
	if len(args) > 0 {
		msg = formatArgs(format, args)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logger.Printf("[%s] %s", level, msg)
}

func formatArgs(format string, args []interface{}) string {
	result := format
	for _, arg := range args {
		result = replaceOnce(result, "%v", arg)
	}
	return result
}

func replaceOnce(s, old string, new interface{}) string {
	idx := len(s)
	for i := 0; i < len(s); i++ {
		if i+len(old) <= len(s) && s[i:i+len(old)] == old {
			idx = i
			break
		}
	}
	if idx == len(s) {
		return s
	}
	return s[:idx] + toString(new) + s[idx+len(old):]
}

func toString(v interface{}) string {
	switch val := v.(type) {
	case string:
		return val
	case int:
		return itoa(val)
	case int64:
		return itoa64(val)
	case uint64:
		return itoaUint64(val)
	case float64:
		return itoaFloat(val)
	case bool:
		if val {
			return "true"
		}
		return "false"
	default:
		return "?"
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func itoa64(i int64) string {
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func itoaUint64(i uint64) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func itoaFloat(f float64) string {
	if f == 0 {
		return "0"
	}
	neg := false
	if f < 0 {
		neg = true
		f = -f
	}
	scaled := f * 100
	iv := uint64(scaled + 0.5)
	intPart := iv / 100
	fracPart := iv % 100
	var b []byte
	if intPart == 0 {
		b = append(b, '0')
	} else {
		for intPart > 0 {
			b = append([]byte{byte('0' + intPart%10)}, b...)
			intPart /= 10
		}
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	b = append(b, '.')
	b = append(b, byte('0'+fracPart/10))
	b = append(b, byte('0'+fracPart%10))
	return string(b)
}
