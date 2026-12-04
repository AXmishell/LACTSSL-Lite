package api

import (
	"testing"

	"github.com/gin-gonic/gin"
)

// TestRegisterAPIRoutes 确保新增路由不会与既有静态/参数路由冲突。
func TestRegisterAPIRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{}
	r := gin.New()
	s.registerAPI(r.Group("/api"))
}
