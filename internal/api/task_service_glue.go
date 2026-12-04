package api

import (
	"time"

	"lactssl/internal/model"
	"lactssl/internal/service"
)

// taskService 返回任务配置服务。New 会注入实例；这里保留懒初始化以兼容
// 直接构造 Server 的测试与嵌入式调用。
func (s *Server) taskService() *service.TaskService {
	if s.Tasks == nil {
		s.Tasks = service.NewTaskService(s.Store, s.Manager)
	}
	return s.Tasks
}

func (s *Server) fillTaskBody(body *taskBody) error {
	return s.taskService().NormalizeTask(body)
}

func (s *Server) normalizeTargetFlow(body *taskBody) error {
	return s.taskService().NormalizeTargetFlow(body)
}

func (s *Server) nextRunForTask(task *model.Task) *time.Time {
	return s.taskService().NextRunForTask(task)
}
