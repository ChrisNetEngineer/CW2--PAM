export type ApiErrorBody = {
  error: {
    code: string
    message: string
    requestId: string
  }
}

export function errorBody(code: string, message: string, requestId: string): ApiErrorBody {
  return {
    error: {
      code,
      message,
      requestId,
    },
  }
}
