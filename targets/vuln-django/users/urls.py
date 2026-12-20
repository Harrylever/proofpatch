from django.urls import path

from . import views

urlpatterns = [
    path("users/search/", views.search),
    path("ping/", views.ping),
]
