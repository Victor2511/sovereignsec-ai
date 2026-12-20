"""Contrato síncrono para una capacidad individual."""

from abc import ABC, abstractmethod
from typing import Generic, TypeVar

from pydantic import BaseModel, TypeAdapter, ValidationError

from .contracts import SkillContext, SkillId, SkillRequest, SkillResult
from .exceptions import SkillContractError

Input = TypeVar("Input", bound=BaseModel)
Output = TypeVar("Output", bound=BaseModel)


class BaseSkill(ABC, Generic[Input, Output]):
    """Cada implementación declara sus modelos concretos y recibe solo su entrada."""

    def __init__(self, skill_id: str, input_type: type[Input], output_type: type[Output]) -> None:
        try:
            self.skill_id = TypeAdapter(SkillId).validate_python(skill_id, strict=True)
        except ValidationError:
            raise SkillContractError("Identificador de skill inválido.") from None
        self.input_type = input_type
        self.output_type = output_type

    def execute(self, request: SkillRequest[Input]) -> SkillResult[Output]:
        if request.context.skill_id != self.skill_id:
            raise SkillContractError("La solicitud corresponde a otra skill.")
        if not isinstance(request.payload, self.input_type):
            raise SkillContractError("Modelo de entrada incompatible.")
        output = self.run(request.payload, request.context)
        if not isinstance(output, self.output_type):
            raise SkillContractError("Modelo de salida incompatible.")
        return SkillResult[self.output_type](context=request.context, output=output)

    @abstractmethod
    def run(self, payload: Input, context: SkillContext) -> Output:
        """Implementa la operación de dominio sin gestionar el enrutamiento."""
