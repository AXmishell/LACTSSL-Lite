package pluginproto

import protocol "lactssl/internal/plugin/sdk/protocol"

type (
	DeployManifest          = protocol.DeployManifest
	Deployer                = protocol.Deployer
	DeployField             = protocol.DeployField
	DeployOption            = protocol.DeployOption
	DeployCondition         = protocol.DeployCondition
	DeployObjectRule        = protocol.DeployObjectRule
	DeployOptionsRequest    = protocol.DeployOptionsRequest
	DeployOptionsResponse   = protocol.DeployOptionsResponse
	DeployPlanRequest       = protocol.DeployPlanRequest
	DeployPlanObject        = protocol.DeployPlanObject
	DeployPlanResponse      = protocol.DeployPlanResponse
	DeployChallengeRequest  = protocol.DeployChallengeRequest
	DeployChallengeResponse = protocol.DeployChallengeResponse
	DeployRequest           = protocol.DeployRequest
	Certificate             = protocol.Certificate
)
