package contract

import (
	"fmt"
	"strconv"
	"strings"
)

// Version 是能力接口的版本号。接口只使用主/次版本做兼容判断，
// 补丁号可以出现在声明中，但不参与兼容性计算。
type Version struct {
	Major int
	Minor int
}

// NewVersion 构造一个接口版本。
func NewVersion(major, minor int) Version {
	return Version{Major: major, Minor: minor}
}

// ParseVersion 解析 "1"、"1.2" 或 "1.2.3" 形式的版本号。
// 只保留主/次版本；补丁号被接受但忽略，便于插件声明更细的语义版本。
func ParseVersion(raw string) (Version, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	if raw == "" {
		return Version{}, fmt.Errorf("版本号为空")
	}
	parts := strings.Split(raw, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return Version{}, fmt.Errorf("版本号格式不合法: %q", raw)
	}
	numbers := make([]int, len(parts))
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 {
			return Version{}, fmt.Errorf("版本号格式不合法: %q", raw)
		}
		numbers[i] = value
	}
	version := Version{Major: numbers[0]}
	if len(numbers) > 1 {
		version.Minor = numbers[1]
	}
	return version, nil
}

// String 返回规范化的主/次版本号。
func (v Version) String() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// Compare 比较两个版本，返回 -1、0 或 1。
func (v Version) Compare(other Version) int {
	if v.Major != other.Major {
		if v.Major < other.Major {
			return -1
		}
		return 1
	}
	if v.Minor != other.Minor {
		if v.Minor < other.Minor {
			return -1
		}
		return 1
	}
	return 0
}

// CompatibleWith 判断声明版本 v 是否能在宿主版本 host 上运行。
// 主版本必须一致；宿主次版本必须不低于声明版本。
func (v Version) CompatibleWith(host Version) bool {
	return v.Major == host.Major && host.Minor >= v.Minor
}

// IsZero 表示版本未声明。
func (v Version) IsZero() bool {
	return v.Major == 0 && v.Minor == 0
}
