import ast
from django.http import HttpResponse

def view(request):
    ast.literal_eval(request.GET["expr"])
    render_template_string("<p>{{ name }}</p>", name=request.args["name"])
    render(request, "page.html", {"name": request.POST["name"]})
