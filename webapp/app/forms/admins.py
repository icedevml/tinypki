from starlette_wtf import StarletteForm
from wtforms import StringField, HiddenField
from wtforms.validators import DataRequired, AnyOf


class RemoveAdminForm(StarletteForm):
    action = HiddenField(validators=[DataRequired(), AnyOf(["remove_admin"])])
    name = StringField("", validators=[DataRequired()])
