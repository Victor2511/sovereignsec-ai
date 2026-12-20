"""Errores del contrato independientes de los proveedores de inferencia."""


class SkillContractError(ValueError):
    """La declaración de una skill y el mensaje recibido son incompatibles."""
