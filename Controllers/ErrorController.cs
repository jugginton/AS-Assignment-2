using Microsoft.AspNetCore.Mvc;

namespace Assignment1.Controllers
{
    public class ErrorController : Controller
    {
        [Route("/Error/{statusCode}")]
        public IActionResult HandleError(int statusCode)
        {
            var errorView = statusCode switch
            {
                404 => "NotFound",
                403 => "Forbidden",
                500 => "InternalServerError",
                _ => "Error"
            };

            ViewData["StatusCode"] = statusCode;
            return View(errorView);
        }

        [Route("/Error")]
        public IActionResult Error()
        {
            return View("Error");
        }
    }
}
