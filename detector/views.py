import re

from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import AuthenticationForm
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme

from .forms import EmailAnalysisForm, SignUpForm
from .models import EmailPrediction

def home(request):
    return render(request, "pages/home.html")


def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    form = SignUpForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        login(request, user)
        messages.success(request, "Your account is ready. Welcome to SpamGuard.")
        return redirect("dashboard")
    return render(request, "auth/register.html", {"form": form})


def login_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    form = AuthenticationForm(request, data=request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.get_user()
        login(request, user)
        destination = request.POST.get("next") or request.GET.get("next") or "dashboard"
        if not url_has_allowed_host_and_scheme(
            destination,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            destination = "dashboard"
        return redirect(destination)
    return render(request, "auth/login.html", {"form": form})


def logout_view(request):
    if request.method != "POST":
        return redirect("dashboard" if request.user.is_authenticated else "home")
    logout(request)
    messages.info(request, "You have been securely signed out.")
    return redirect("home")


@login_required
def dashboard(request):
    predictions = EmailPrediction.objects.filter(user=request.user)
    stats = predictions.aggregate(
        total=Count("id"),
        spam=Count("id", filter=Q(is_spam=True)),
        safe=Count("id", filter=Q(is_spam=False)),
    )
    total = stats["total"] or 0
    stats["spam_percent"] = round(stats["spam"] * 100 / total) if total else 0
    return render(
        request,
        "pages/dashboard.html",
        {
            "stats": stats,
            "latest_predictions": predictions[:5],
        },
    )


@login_required
def analyze(request):
    form = EmailAnalysisForm(request.POST or None)
    result = None
    if request.method == "POST" and form.is_valid():
        from spam_ml.inference import predict_message

        message = form.cleaned_data["message"]
        try:
            result = predict_message(message)
        except FileNotFoundError as exc:
            messages.error(request, str(exc))
        else:
            excerpt = re.sub(r"\s+", " ", message).strip()[:280]
            prediction = EmailPrediction.objects.create(
                user=request.user,
                is_spam=result["is_spam"],
                spam_probability=result["spam_probability"],
                confidence=result["confidence"],
                message_excerpt=excerpt,
            )
            result["prediction"] = prediction
    return render(
        request,
        "pages/analyze.html",
        {"form": form, "result": result},
    )


@login_required
def history(request):
    user_predictions = EmailPrediction.objects.filter(user=request.user)
    page_obj = Paginator(user_predictions, 20).get_page(request.GET.get("page"))
    return render(request, "pages/history.html", {"page_obj": page_obj})


def about(request):
    return render(request, "pages/about.html")


def contact(request):
    return render(request, "pages/contact.html")
