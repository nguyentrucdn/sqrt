from django.http import HttpResponse

def view(request):
    eval(request.GET["expr"])  # finds
    exec(request.POST["code"])  # finds
    render_template_string("<p>" + request.args["name"] + "</p>")  # finds
    jinja2.Template(request.POST.get("t")).render()  # finds
