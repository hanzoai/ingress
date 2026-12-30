const getBasePath = () => {
  const baseApiUrl = import.meta.env.APP_BASE_API_URL
  const basePath = window.APIUrl || baseApiUrl || ''

  return basePath.endsWith('/') ? basePath.slice(0, -1) : basePath
}

export const BASE_PATH = getBasePath()
