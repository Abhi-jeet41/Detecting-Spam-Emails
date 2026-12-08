from django import template

register = template.Library()


@register.filter
def percentage(value):
    return f"{float(value) * 100:.1f}"
