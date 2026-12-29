# Plan de envs/demo tal como se entrega: la SCP debe tener destino.

mock_provider "aws" {}

run "scp_adjunta" {
  command = plan

  assert {
    condition     = length(module.security_baseline.scp_target_ids) > 0
    error_message = "La SCP no está adjunta a ninguna OU ni cuenta."
  }
  assert {
    # Formato de TargetId en la API AttachPolicy.
    condition = alltrue([
      for id in module.security_baseline.scp_target_ids :
      can(regex("^(r-[0-9a-z]{4,32}|[0-9]{12}|ou-[0-9a-z]{4,32}-[0-9a-z]{8,32})$", id))
    ])
    error_message = "Un destino de la SCP no es una raíz, una OU ni una cuenta."
  }
}
